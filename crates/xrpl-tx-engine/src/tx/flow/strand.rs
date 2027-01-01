//! Strand construction and path-to-strand conversion (`PaySteps.cpp`).

use std::collections::BTreeSet;

use xrpl_codec::{sf, Currency, Issue, Path, PathSet, PathStep, K_MAX_MP_TOKEN_AMOUNT};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::flags::{
    LSF_HIGH_AUTH, LSF_HIGH_NO_RIPPLE, LSF_LOW_AUTH, LSF_LOW_NO_RIPPLE, LSF_REQUIRE_AUTH,
};
use crate::helpers::{
    account_holds_mpt, can_mpt_trade, can_mpt_transfer, credit_balance, credit_limit,
    is_mpt_authorized, is_mpt_frozen, is_mpt_global_frozen, is_mpt_individual_frozen, read_account,
    FreezeHandling, SpendableHandling,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::tx::amm::get_trading_fee;
use crate::view::ReadView;

use super::book::{AmmContext, AmmLiquidity, BookStep};
use super::direct::DirectStep;
use super::endpoint::{MptEndpointStep, XrpEndpointStep};
use super::{check_freeze, check_no_ripple, IssueExt, OfferCrossing, Quality, Step};

// ============================================================================
// Strand Construction (`PaySteps.cpp`)
// ============================================================================

#[derive(Debug, Clone)]
struct NormElem {
    account: Option<AccountId>,
    currency: Option<Currency>,
    issuer: Option<AccountId>,
    mpt_id: Option<[u8; 24]>,
}

impl NormElem {
    fn is_account(&self) -> bool {
        self.account.is_some()
    }
    fn has_asset(&self) -> bool {
        self.currency.is_some() || self.mpt_id.is_some()
    }
    fn is_offer(&self) -> bool {
        !self.is_account()
    }
}

#[allow(clippy::too_many_arguments)]
fn make_xrp_endpoint_step(
    view: &dyn ReadView,
    strand_deliver: &Issue,
    offer_crossing: OfferCrossing,
    is_first: bool,
    is_last: bool,
    seen_direct: &mut [BTreeSet<Issue>; 2],
    acc: AccountId,
) -> Result<Result<Step, TER>, TxEngineError> {
    if acc.is_zero() {
        return Ok(Err(TER::TemBadPath));
    }
    if read_account(view, &acc)?.is_none() {
        return Ok(Err(TER::TerNoAccount));
    }
    if !is_first && !is_last {
        return Ok(Err(TER::TemBadPath));
    }
    let (src, dst) = if is_last {
        (&AccountId::ZERO, &acc)
    } else {
        (&acc, &AccountId::ZERO)
    };
    let frz = check_freeze(view, src, dst, &Currency::XRP)?;
    if !frz.is_tes_success() {
        return Ok(Err(frz));
    }
    let idx = if is_last { 0 } else { 1 };
    if !seen_direct[idx].insert(Issue::Xrp) {
        return Ok(Err(TER::TemBadPathLoop));
    }
    let reserve_reduction = if offer_crossing != OfferCrossing::No && is_first {
        match strand_deliver {
            Issue::Iou { currency, issuer }
                if !view.exists(&Keylet::ripple_state(&acc, issuer, currency))? =>
            {
                -1
            }
            Issue::Mpt { mpt_id }
                if acc.as_bytes() != &mpt_id[4..24]
                    && !view.exists(&Keylet::mptoken(
                        &Keylet::mptoken_issuance(mpt_id).key,
                        &acc,
                    ))? =>
            {
                -1
            }
            _ => 0,
        }
    } else {
        0
    };
    Ok(Ok(Step::XrpEndpoint(XrpEndpointStep {
        acc,
        is_last,
        reserve_reduction,
        cache: None,
    })))
}

#[allow(clippy::too_many_arguments)]
fn make_mpt_endpoint_step(
    view: &dyn ReadView,
    prev_step: Option<&Step>,
    strand_src: AccountId,
    strand_dst: AccountId,
    strand_deliver: &Issue,
    is_first: bool,
    is_last: bool,
    offer_crossing: OfferCrossing,
    seen_direct: &mut [BTreeSet<Issue>; 2],
    seen_book_outs: &BTreeSet<Issue>,
    src: AccountId,
    dst: AccountId,
    mpt_id: [u8; 24],
) -> Result<Result<Step, TER>, TxEngineError> {
    if src.is_zero() || dst.is_zero() || src == dst {
        return Ok(Err(TER::TemBadPath));
    }
    if read_account(view, &src)?.is_none() {
        return Ok(Err(TER::TerNoAccount));
    }
    let iss = Issue::Mpt { mpt_id };
    let issuer = AccountId::from_slice(&mpt_id[4..24])?;

    if !(is_first && is_last) {
        let acct = if is_first { &src } else { &dst };
        let frozen = (is_first && is_mpt_global_frozen(view, &mpt_id)?)
            || is_mpt_individual_frozen(view, acct, &mpt_id)?;
        if frozen {
            return Ok(Err(TER::TerLocked));
        }
    }

    if seen_book_outs.contains(&iss) {
        let Some(prev) = prev_step else {
            return Ok(Err(TER::TemBadPathLoop));
        };
        if let Some((_bin, bout)) = prev.book() {
            if *bout != iss {
                return Ok(Err(TER::TemBadPathLoop));
            }
        }
    }

    if (is_first && !seen_direct[0].insert(iss)) || (is_last && !seen_direct[1].insert(iss)) {
        return Ok(Err(TER::TemBadPathLoop));
    }

    if !is_first && !is_last {
        return Ok(Err(TER::TemBadPath));
    }
    if (src != issuer && dst != issuer) || (src == issuer && dst == issuer) {
        return Ok(Err(TER::TemBadPath));
    }

    if offer_crossing == OfferCrossing::No {
        if src != issuer {
            let ter = is_mpt_authorized(view, &src, &mpt_id, false)?;
            if !ter.is_tes_success() {
                return Ok(Err(ter));
            }
        }
        if dst != issuer {
            let ter = is_mpt_authorized(view, &dst, &mpt_id, false)?;
            if !ter.is_tes_success() {
                return Ok(Err(ter));
            }
        }

        let is_direct_between_holders = iss == *strand_deliver
            && strand_src != issuer
            && strand_dst != issuer
            && (is_first || prev_step.is_some_and(|p| !p.is_book()));

        if iss == *strand_deliver && (is_first || prev_step.is_some_and(|p| !p.is_book())) {
            if is_direct_between_holders {
                let holder = if is_first { &src } else { &dst };
                if is_mpt_frozen(view, holder, &mpt_id)? {
                    return Ok(Err(TER::TecLocked));
                }
                let ter = can_mpt_transfer(view, &mpt_id, holder, &strand_dst)?;
                if !ter.is_tes_success() {
                    return Ok(Err(ter));
                }
            }
        } else {
            let ter = can_mpt_trade(view, &mpt_id)?;
            if !ter.is_tes_success() {
                return Ok(Err(ter));
            }
        }

        if prev_step.is_none() {
            let owed = account_holds_mpt(
                view,
                &src,
                &mpt_id,
                FreezeHandling::IgnoreFreeze,
                false,
                SpendableHandling::FullBalance,
            )?;
            if owed.is_zero() || owed.is_negative() {
                return Ok(Err(TER::TecPathDry));
            }
        }
    }

    Ok(Ok(Step::MptEndpoint(MptEndpointStep {
        src,
        dst,
        mpt_id,
        is_last,
        offer_crossing: offer_crossing != OfferCrossing::No,
        has_prev_step: prev_step.is_some(),
        cache: None,
    })))
}

#[allow(clippy::too_many_arguments)]
fn make_direct_step(
    view: &dyn ReadView,
    prev_step: Option<&Step>,
    is_first: bool,
    is_last: bool,
    offer_crossing: OfferCrossing,
    seen_direct: &mut [BTreeSet<Issue>; 2],
    seen_book_outs: &BTreeSet<Issue>,
    src: AccountId,
    dst: AccountId,
    currency: Currency,
) -> Result<Result<Step, TER>, TxEngineError> {
    if src.is_zero() || dst.is_zero() || src == dst {
        return Ok(Err(TER::TemBadPath));
    }
    let Some(sle_src) = read_account(view, &src)? else {
        return Ok(Err(TER::TerNoAccount));
    };

    if !(is_first && is_last) {
        let frz = check_freeze(view, &src, &dst, &currency)?;
        if !frz.is_tes_success() {
            return Ok(Err(frz));
        }
    }

    if let Some(prev_src) = prev_step.and_then(Step::direct_step_src_acct) {
        let nr = check_no_ripple(view, &prev_src, &src, &dst, &currency)?;
        if !nr.is_tes_success() {
            return Ok(Err(nr));
        }
    }

    let src_issue = Issue::iou(currency, src)?;
    let dst_issue = Issue::iou(currency, dst)?;

    if seen_book_outs.contains(&src_issue) {
        let Some(prev) = prev_step else {
            return Ok(Err(TER::TemBadPathLoop));
        };
        if let Some((_bin, bout)) = prev.book() {
            if *bout != src_issue {
                return Ok(Err(TER::TemBadPathLoop));
            }
        }
    }

    if !seen_direct[0].insert(src_issue) || !seen_direct[1].insert(dst_issue) {
        return Ok(Err(TER::TemBadPathLoop));
    }

    if offer_crossing == OfferCrossing::No {
        let line_k = Keylet::ripple_state(&src, &dst, &currency);
        let Some(sle_line) = view.read(&line_k)? else {
            return Ok(Err(TER::TerNoLine));
        };
        let owed = credit_balance(view, &dst, &src, &currency)?;
        let auth_flag = if src > dst {
            LSF_HIGH_AUTH
        } else {
            LSF_LOW_AUTH
        };
        let zero_bal = sle_line
            .get_amount(&sf::BALANCE)
            .is_some_and(|a| a.is_zero());
        let needs_auth_check = if view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0) {
            owed.is_zero() || owed.is_negative()
        } else {
            zero_bal
        };
        if sle_src.is_flag(LSF_REQUIRE_AUTH) && !sle_line.is_flag(auth_flag) && needs_auth_check {
            return Ok(Err(TER::TerNoAuth));
        }
        if (owed.is_zero() || owed.is_negative())
            && !crate::tx::amm::check_amm_lpt_auth(view, &src, &dst)?.is_tes_success()
        {
            return Ok(Err(TER::TerNoAuth));
        }
        if prev_step.is_some_and(Step::is_book)
            && sle_line.is_flag(if src > dst {
                LSF_HIGH_NO_RIPPLE
            } else {
                LSF_LOW_NO_RIPPLE
            })
        {
            return Ok(Err(TER::TerNoRipple));
        }

        if owed.is_zero() || owed.is_negative() {
            let limit = credit_limit(view, &dst, &src, &currency)?;
            if owed.neg() >= limit {
                return Ok(Err(TER::TecPathDry));
            }
        }
    }

    Ok(Ok(Step::Direct(DirectStep {
        src,
        dst,
        currency,
        is_last,
        offer_crossing: offer_crossing != OfferCrossing::No,
        cache: None,
    })))
}

#[allow(clippy::too_many_arguments)]
fn make_book_step(
    view: &dyn ReadView,
    prev_step: Option<&Step>,
    is_first: bool,
    strand_src: AccountId,
    strand_dst: AccountId,
    strand_deliver: Issue,
    owner_pays_transfer_fee: bool,
    offer_crossing: OfferCrossing,
    default_path: bool,
    quality_threshold: Option<Quality>,
    domain: Option<Hash256>,
    seen_direct: &mut [BTreeSet<Issue>; 2],
    seen_book_outs: &mut BTreeSet<Issue>,
    amm_ctx: &AmmContext,
    book_in: Issue,
    book_out: Issue,
) -> Result<Result<Step, TER>, TxEngineError> {
    if book_in == book_out {
        return Ok(Err(TER::TemBadPath));
    }

    if is_first
        && matches!(book_in, Issue::Mpt { .. })
        && book_in.issuer_or_zero() == strand_src
        && view.rules().enabled(&feature_ids::MP_TOKENS_V2)
    {
        seen_direct[0].insert(book_in);
    }

    if !seen_book_outs.insert(book_out) || seen_direct[0].contains(&book_out) {
        return Ok(Err(TER::TemBadPathLoop));
    }
    if seen_direct[1].contains(&book_out) {
        return Ok(Err(TER::TemBadPathLoop));
    }

    for iss in [&book_in, &book_out] {
        let iss_acc = iss.issuer_or_zero();
        if !iss_acc.is_zero() && read_account(view, &iss_acc)?.is_none() {
            return Ok(Err(TER::TecNoIssuer));
        }
    }

    if let Some(prev_src) = prev_step.and_then(Step::direct_step_src_acct) {
        if let Issue::Iou { currency, issuer } = book_in {
            let Some(sle) = view.read(&Keylet::ripple_state(&prev_src, &issuer, &currency))? else {
                return Ok(Err(TER::TerNoLine));
            };
            if sle.is_flag(if issuer > prev_src {
                LSF_HIGH_NO_RIPPLE
            } else {
                LSF_LOW_NO_RIPPLE
            }) {
                return Ok(Err(TER::TerNoRipple));
            }
        }
    }

    if let Issue::Mpt { mpt_id } = book_in {
        let ter = can_mpt_trade(view, &mpt_id)?;
        if !ter.is_tes_success() {
            return Ok(Err(ter));
        }
    }
    if let Issue::Mpt { mpt_id } = book_out {
        let ter = can_mpt_trade(view, &mpt_id)?;
        if !ter.is_tes_success() {
            return Ok(Err(ter));
        }
    }

    let max_in = if let Issue::Mpt { mpt_id } = book_in {
        view.read(&Keylet::mptoken_issuance(&mpt_id))?.map(|sle| {
            sle.get_u64(&sf::MAXIMUM_AMOUNT)
                .unwrap_or(K_MAX_MP_TOKEN_AMOUNT)
        })
    } else {
        None
    };

    let amm_liquidity = if let Some(amm_sle) = view.read(&Keylet::amm(&book_in, &book_out))? {
        if !amm_sle
            .get_amount(&sf::LP_TOKEN_BALANCE)
            .is_none_or(|a| a.is_zero())
        {
            if let Some(amm_acct) = amm_sle.get_account(&sf::ACCOUNT) {
                let tfee = get_trading_fee(view, &amm_sle, &amm_ctx.account());
                Some(AmmLiquidity::new(
                    view,
                    amm_acct,
                    tfee,
                    book_in,
                    book_out,
                    amm_ctx.clone(),
                )?)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    Ok(Ok(Step::Book(Box::new(BookStep {
        book_in,
        book_out,
        domain,
        strand_src,
        strand_dst,
        strand_deliver,
        owner_pays_transfer_fee,
        offer_crossing,
        default_path,
        has_prev_step: prev_step.is_some(),
        quality_threshold,
        max_in,
        amm_ctx: amm_ctx.clone(),
        amm_liquidity,
        inactive: false,
        offers_used: 0,
        cache_in: None,
        cache_out: None,
        fatal_ter: None,
    }))))
}

#[allow(clippy::too_many_arguments)]
fn to_strand(
    view: &dyn ReadView,
    src: AccountId,
    dst: AccountId,
    deliver: Issue,
    limit_quality: Option<Quality>,
    send_max_issue: Option<Issue>,
    path: &[PathStep],
    owner_pays_transfer_fee: bool,
    offer_crossing: OfferCrossing,
    amm_ctx: &AmmContext,
    domain: Option<Hash256>,
) -> Result<Result<Vec<Step>, TER>, TxEngineError> {
    if src.is_zero()
        || dst.is_zero()
        || src == AccountId::NO_ACCOUNT
        || dst == AccountId::NO_ACCOUNT
        || deliver.issuer_or_zero() == AccountId::NO_ACCOUNT
        || send_max_issue.is_some_and(|i| i.issuer_or_zero() == AccountId::NO_ACCOUNT)
        || (matches!(deliver, Issue::Mpt { .. }) && deliver.issuer_or_zero().is_zero())
        || send_max_issue
            .is_some_and(|i| matches!(i, Issue::Mpt { .. }) && i.issuer_or_zero().is_zero())
    {
        return Ok(Err(TER::TemBadPath));
    }

    for (idx, pe) in path.iter().enumerate() {
        let t = pe.node_type();
        if t == 0 {
            return Ok(Err(TER::TemBadPath));
        }
        let has_account = pe.account.is_some();
        let has_issuer = pe.issuer.is_some();
        let has_currency = pe.currency.is_some();
        let has_mpt = pe.mpt_id.is_some();
        let has_asset = has_currency || has_mpt;

        if has_account && (has_issuer || has_currency) {
            return Ok(Err(TER::TemBadPath));
        }
        if has_mpt && (has_currency || has_account) {
            return Ok(Err(TER::TemBadPath));
        }
        if let Some(iss) = pe.issuer {
            if iss.is_zero() || iss == AccountId::NO_ACCOUNT {
                return Ok(Err(TER::TemBadPath));
            }
        }
        if let Some(acc) = pe.account {
            if acc.is_zero() || acc == AccountId::NO_ACCOUNT {
                return Ok(Err(TER::TemBadPath));
            }
        }
        if let (Some(cur), Some(iss)) = (pe.currency, pe.issuer) {
            if cur.is_xrp() != iss.is_zero() {
                return Ok(Err(TER::TemBadPath));
            }
        }
        if let (Some(mpt), Some(iss)) = (pe.mpt_id, pe.issuer) {
            if iss.as_bytes() != &mpt[4..24] {
                return Ok(Err(TER::TemBadPath));
            }
        }
        if idx > 0 && path[idx - 1].mpt_id.is_some() && (has_account || (has_issuer && !has_asset))
        {
            return Ok(Err(TER::TemBadPath));
        }
    }

    let mut cur_issue = match send_max_issue.unwrap_or(deliver) {
        Issue::Xrp => Issue::Xrp,
        Issue::Iou { currency, .. } => Issue::iou(currency, src)?,
        Issue::Mpt { mpt_id } => Issue::Mpt { mpt_id },
    };

    let mut norm: Vec<NormElem> = Vec::with_capacity(4 + path.len());
    norm.push(match cur_issue {
        Issue::Xrp => NormElem {
            account: Some(src),
            currency: Some(Currency::XRP),
            issuer: Some(AccountId::ZERO),
            mpt_id: None,
        },
        Issue::Iou { currency, issuer } => NormElem {
            account: Some(src),
            currency: Some(currency),
            issuer: Some(issuer),
            mpt_id: None,
        },
        Issue::Mpt { mpt_id } => NormElem {
            account: Some(src),
            currency: None,
            issuer: Some(cur_issue.issuer_or_zero()),
            mpt_id: Some(mpt_id),
        },
    });

    if let Some(sm) = send_max_issue {
        if sm.issuer_or_zero() != src
            && (path.is_empty() || path[0].account != Some(sm.issuer_or_zero()))
        {
            norm.push(NormElem {
                account: Some(sm.issuer_or_zero()),
                currency: None,
                issuer: None,
                mpt_id: None,
            });
        }
    }

    for pe in path {
        norm.push(NormElem {
            account: pe.account,
            currency: pe.currency,
            issuer: pe.issuer,
            mpt_id: pe.mpt_id,
        });
    }

    let last_asset = norm.iter().rev().find(|e| e.has_asset());
    let matches_deliver_asset = match deliver {
        Issue::Xrp => last_asset.and_then(|e| e.currency) == Some(Currency::XRP),
        Issue::Iou { currency, .. } => last_asset.and_then(|e| e.currency) == Some(currency),
        Issue::Mpt { mpt_id } => last_asset.and_then(|e| e.mpt_id) == Some(mpt_id),
    };
    let last_asset_iss = last_asset.and_then(|e| e.issuer).unwrap_or(AccountId::ZERO);

    if !matches_deliver_asset
        || (offer_crossing != OfferCrossing::No && last_asset_iss != deliver.issuer_or_zero())
    {
        norm.push(match deliver {
            Issue::Xrp => NormElem {
                account: None,
                currency: Some(Currency::XRP),
                issuer: Some(AccountId::ZERO),
                mpt_id: None,
            },
            Issue::Iou { currency, issuer } => NormElem {
                account: None,
                currency: Some(currency),
                issuer: Some(issuer),
                mpt_id: None,
            },
            Issue::Mpt { mpt_id } => NormElem {
                account: None,
                currency: None,
                issuer: Some(deliver.issuer_or_zero()),
                mpt_id: Some(mpt_id),
            },
        });
    }

    let deliver_iss = deliver.issuer_or_zero();
    if !(norm.last().is_some_and(|e| e.account == Some(deliver_iss)) || dst == deliver_iss) {
        norm.push(NormElem {
            account: Some(deliver_iss),
            currency: None,
            issuer: None,
            mpt_id: None,
        });
    }

    if !norm.last().is_some_and(|e| e.account == Some(dst)) {
        norm.push(NormElem {
            account: Some(dst),
            currency: None,
            issuer: None,
            mpt_id: None,
        });
    }

    if norm.len() < 2 {
        return Ok(Err(TER::TemBadPath));
    }

    let is_default_path = path.is_empty();
    let mut result: Vec<Step> = Vec::with_capacity(2 * norm.len());
    let mut seen_direct: [BTreeSet<Issue>; 2] = [BTreeSet::new(), BTreeSet::new()];
    let mut seen_book_outs: BTreeSet<Issue> = BTreeSet::new();

    for i in 0..(norm.len() - 1) {
        let cur = &norm[i];
        let next = &norm[i + 1];

        if matches!(cur_issue, Issue::Mpt { .. }) && cur.currency.is_some() {
            cur_issue = Issue::Xrp;
        }

        let mut next_issuer = cur_issue.issuer_or_zero();
        if let Some(acc) = cur.account {
            next_issuer = acc;
        } else if let Some(iss) = cur.issuer {
            next_issuer = iss;
        }

        if let Some(c) = cur.currency {
            cur_issue = if c.is_xrp() {
                Issue::Xrp
            } else if next_issuer.is_zero() || next_issuer == AccountId::NO_ACCOUNT {
                Issue::Iou {
                    currency: c,
                    issuer: next_issuer,
                }
            } else {
                Issue::iou(c, next_issuer)?
            };
        } else if let Some(mpt_id) = cur.mpt_id {
            cur_issue = Issue::Mpt { mpt_id };
        } else if let Issue::Iou { currency, .. } = cur_issue {
            cur_issue = Issue::Iou {
                currency,
                issuer: next_issuer,
            };
        }

        if cur.is_offer() && next.is_account() {
            let next_acc = next.account.unwrap_or(AccountId::ZERO);
            if cur_issue.issuer_or_zero() != next_acc && !next_acc.is_zero() {
                if matches!(cur_issue, Issue::Xrp) {
                    if i != norm.len() - 2 {
                        return Ok(Err(TER::TemBadPath));
                    }
                    let step_res = make_xrp_endpoint_step(
                        view,
                        &deliver,
                        offer_crossing,
                        result.is_empty(),
                        false,
                        &mut seen_direct,
                        next_acc,
                    )?;
                    match step_res {
                        Ok(s) => result.push(s),
                        Err(e) => return Ok(Err(e)),
                    }
                } else if !matches!(cur_issue, Issue::Mpt { .. }) {
                    let cur_c = cur_issue.currency_or_xrp();
                    let cur_i = cur_issue.issuer_or_zero();
                    let step_res = make_direct_step(
                        view,
                        result.last(),
                        result.is_empty(),
                        false,
                        offer_crossing,
                        &mut seen_direct,
                        &seen_book_outs,
                        cur_i,
                        next_acc,
                        cur_c,
                    )?;
                    match step_res {
                        Ok(s) => result.push(s),
                        Err(e) => return Ok(Err(e)),
                    }
                }
            }
            continue;
        }

        let is_last = i == norm.len() - 2;
        let is_first = result.is_empty();
        let step_res = if is_first && cur.is_account() && matches!(cur_issue, Issue::Xrp) {
            make_xrp_endpoint_step(
                view,
                &deliver,
                offer_crossing,
                is_first,
                is_last,
                &mut seen_direct,
                cur.account.unwrap_or(AccountId::ZERO),
            )?
        } else if is_last && cur.account == Some(AccountId::ZERO) && next.is_account() {
            make_xrp_endpoint_step(
                view,
                &deliver,
                offer_crossing,
                is_first,
                is_last,
                &mut seen_direct,
                next.account.unwrap_or(AccountId::ZERO),
            )?
        } else if cur.is_account() && next.is_account() {
            if let Issue::Mpt { mpt_id } = cur_issue {
                make_mpt_endpoint_step(
                    view,
                    result.last(),
                    src,
                    dst,
                    &deliver,
                    is_first,
                    is_last,
                    offer_crossing,
                    &mut seen_direct,
                    &seen_book_outs,
                    cur.account.unwrap_or(AccountId::ZERO),
                    next.account.unwrap_or(AccountId::ZERO),
                    mpt_id,
                )?
            } else {
                make_direct_step(
                    view,
                    result.last(),
                    is_first,
                    is_last,
                    offer_crossing,
                    &mut seen_direct,
                    &seen_book_outs,
                    cur.account.unwrap_or(AccountId::ZERO),
                    next.account.unwrap_or(AccountId::ZERO),
                    cur_issue.currency_or_xrp(),
                )?
            }
        } else {
            let out_issue = if let Some(out_mpt) = next.mpt_id {
                Issue::Mpt { mpt_id: out_mpt }
            } else if let Some(out_cur) = next.currency {
                if out_cur.is_xrp() {
                    if matches!(cur_issue, Issue::Xrp) {
                        return Ok(Err(TER::TemBadPath));
                    }
                    Issue::Xrp
                } else {
                    Issue::Iou {
                        currency: out_cur,
                        issuer: next.issuer.unwrap_or_else(|| cur_issue.issuer_or_zero()),
                    }
                }
            } else {
                match cur_issue {
                    Issue::Xrp => return Ok(Err(TER::TemBadPath)),
                    Issue::Mpt { mpt_id } => Issue::Mpt { mpt_id },
                    Issue::Iou { currency, issuer } => Issue::Iou {
                        currency,
                        issuer: next.issuer.unwrap_or(issuer),
                    },
                }
            };
            make_book_step(
                view,
                result.last(),
                is_first,
                src,
                dst,
                deliver,
                owner_pays_transfer_fee,
                offer_crossing,
                is_default_path,
                limit_quality,
                domain,
                &mut seen_direct,
                &mut seen_book_outs,
                amm_ctx,
                cur_issue,
                out_issue,
            )?
        };

        match step_res {
            Ok(s) => result.push(s),
            Err(e) => return Ok(Err(e)),
        }
    }

    // Validate strand connectivity (`checkStrand`)
    let mut cur_acc = src;
    let mut chk_issue = match send_max_issue.unwrap_or(deliver) {
        Issue::Xrp => Issue::Xrp,
        Issue::Iou { currency, .. } => Issue::iou(currency, src)?,
        Issue::Mpt { mpt_id } => Issue::Mpt { mpt_id },
    };
    for s in &result {
        let (a0, a1) = s.direct_step_accts();
        if a0 != cur_acc {
            return Ok(Err(TER::TemBadPath));
        }
        if let Some((bin, bout)) = s.book() {
            if chk_issue != *bin {
                return Ok(Err(TER::TemBadPath));
            }
            chk_issue = *bout;
        } else if let Issue::Iou { currency, .. } = chk_issue {
            chk_issue = Issue::iou(currency, a1)?;
        }
        cur_acc = a1;
    }
    let same_asset = match (chk_issue, deliver) {
        (Issue::Xrp, Issue::Xrp) => true,
        (Issue::Mpt { mpt_id: a }, Issue::Mpt { mpt_id: b }) => a == b,
        (Issue::Iou { currency: a, .. }, Issue::Iou { currency: b, .. }) => a == b,
        _ => false,
    };
    if cur_acc != dst
        || !same_asset
        || (chk_issue.issuer_or_zero() != deliver_iss && chk_issue.issuer_or_zero() != dst)
    {
        return Ok(Err(TER::TemBadPath));
    }

    Ok(Ok(result))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn to_strands(
    view: &dyn ReadView,
    src: AccountId,
    dst: AccountId,
    deliver: Issue,
    limit_quality: Option<Quality>,
    send_max_issue: Option<Issue>,
    paths: Option<&PathSet>,
    add_default_path: bool,
    owner_pays_transfer_fee: bool,
    offer_crossing: OfferCrossing,
    amm_ctx: &AmmContext,
    domain: Option<Hash256>,
) -> Result<Result<Vec<Vec<Step>>, TER>, TxEngineError> {
    let explicit_paths: &[Path] = paths.map_or(&[], |p| p.0.as_slice());
    let mut strands: Vec<Vec<Step>> = Vec::with_capacity(1 + explicit_paths.len());

    let push_unique = |list: &mut Vec<Vec<Step>>, s: Vec<Step>| {
        if !list.iter().any(|existing| existing == &s) {
            list.push(s);
        }
    };

    if add_default_path {
        match to_strand(
            view,
            src,
            dst,
            deliver,
            limit_quality,
            send_max_issue,
            &[],
            owner_pays_transfer_fee,
            offer_crossing,
            amm_ctx,
            domain,
        )? {
            Ok(strand) if !strand.is_empty() => push_unique(&mut strands, strand),
            Ok(_) => return Ok(Err(TER::TefException)),
            Err(ter) => {
                if ter.is_tem_malformed() || explicit_paths.is_empty() {
                    return Ok(Err(ter));
                }
            }
        }
    } else if explicit_paths.is_empty() {
        return Ok(Err(TER::TemRippleEmpty));
    }

    let mut last_fail = TER::TesSuccess;
    for p in explicit_paths {
        match to_strand(
            view,
            src,
            dst,
            deliver,
            limit_quality,
            send_max_issue,
            p,
            owner_pays_transfer_fee,
            offer_crossing,
            amm_ctx,
            domain,
        )? {
            Ok(strand) if !strand.is_empty() => push_unique(&mut strands, strand),
            Ok(_) => return Ok(Err(TER::TefException)),
            Err(ter) => {
                last_fail = ter;
                if ter.is_tem_malformed() {
                    return Ok(Err(ter));
                }
            }
        }
    }

    if strands.is_empty() {
        return Ok(Err(last_fail));
    }
    Ok(Ok(strands))
}
