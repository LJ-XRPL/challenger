//! CLOB + AMM book-crossing step (`BookStep.cpp`, `OfferStream.cpp`, `BookTip.cpp`,
//! `AMMLiquidity`, `AMMOffer`).

use std::cell::Cell;
use std::rc::Rc;

use xrpl_codec::{sf, Currency, Issue, LedgerEntryType, RoundingMode, STAmount, STObject};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::helpers::{
    account_funds, account_holds_mpt, can_mpt_trade, can_mpt_transfer, direct_send_no_fee,
    is_deep_frozen, is_mpt_authorized, is_mpt_frozen, mpt_send_with_opts, mpt_transfer_rate,
    offer_delete, ripple_credit, transfer_rate, FreezeHandling, SpendableHandling, QUALITY_ONE,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::tx::amm::{amm_pool_holds, is_issue_frozen_for_acct};
pub(super) use crate::tx::amm_math::{
    amm_swap_asset_in_with_fix as swap_asset_in, amm_swap_asset_out_with_fix as swap_asset_out,
};
use crate::tx::amm_math::{change_spot_price_quality, fee_mult, Number};
use crate::view::{ApplyView, PaymentSandbox, ReadView};

use super::{
    check_require_auth_iou, decrement_u256, divide_rate, multiply_rate, offer_in_domain,
    sum_amounts, with_issue, DebtDirection, IssueExt, OfferCrossing, Quality, Step,
    K_MAX_OFFERS_PER_STEP,
};

#[derive(Debug, Clone)]
struct BookTipEntry {
    dir_key: Hash256,
    page_num: u64,
    quality: Quality,
    offer_key: Hash256,
    offer_sle: Option<STObject>,
}

fn dir_first(
    view: &dyn ReadView,
    root_key: Hash256,
) -> Result<Option<(u64, Hash256)>, TxEngineError> {
    let mut visited = std::collections::HashSet::new();
    let mut page = 0u64;
    while visited.insert(page) {
        let page_keylet = Keylet::page(root_key, page);
        let Some(dir_sle) = view.read(&page_keylet)? else {
            return Ok(None);
        };
        if let Some(first_key) = dir_sle
            .get_vector256(&sf::INDEXES)
            .and_then(|v| v.first().copied())
        {
            return Ok(Some((page, first_key)));
        }
        let next_page = dir_sle.get_u64(&sf::INDEX_NEXT).unwrap_or(0);
        if next_page == 0 {
            return Ok(None);
        }
        page = next_page;
    }
    Ok(None)
}

const K_MAX_AMM_ITERATIONS: u16 = 30;

const K_FIB_SEQ: [u32; 30] = [
    1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610, 987, 1597, 2584, 4181, 6765, 10946,
    17711, 28657, 46368, 75025, 121393, 196418, 317811, 514229, 832040, 1346269,
];

#[derive(Debug)]
struct AmmContextInner {
    account: AccountId,
    multi_path: Cell<bool>,
    amm_used: Cell<bool>,
    amm_iters: Cell<u16>,
}

#[derive(Debug, Clone)]
pub(super) struct AmmContext(Rc<AmmContextInner>);

impl AmmContext {
    pub(super) fn new(account: AccountId, multi_path: bool) -> Self {
        Self(Rc::new(AmmContextInner {
            account,
            multi_path: Cell::new(multi_path),
            amm_used: Cell::new(false),
            amm_iters: Cell::new(0),
        }))
    }

    pub(super) fn account(&self) -> AccountId {
        self.0.account
    }

    pub(super) fn multi_path(&self) -> bool {
        self.0.multi_path.get()
    }

    pub(super) fn set_multi_path(&self, v: bool) {
        self.0.multi_path.set(v);
    }

    pub(super) fn set_amm_used(&self) {
        self.0.amm_used.set(true);
    }

    pub(super) fn clear(&self) {
        self.0.amm_used.set(false);
    }

    pub(super) fn update(&self) {
        if self.0.amm_used.get() {
            self.0
                .amm_iters
                .set(self.0.amm_iters.get().saturating_add(1));
        }
        self.0.amm_used.set(false);
    }

    pub(super) fn cur_iters(&self) -> u16 {
        self.0.amm_iters.get()
    }

    pub(super) fn max_iters_reached(&self) -> bool {
        self.0.amm_iters.get() >= K_MAX_AMM_ITERATIONS
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OfferType {
    Clob,
    Amm,
}

#[derive(Debug, Clone)]
pub(super) struct QualityFunction {
    m: Number,
    b: Number,
    constant_quality: Option<Quality>,
}

impl QualityFunction {
    pub(super) fn clob_like(quality: Quality) -> Result<Self, TxEngineError> {
        let rate = Number::from_amount(&quality.rate()?);
        if rate <= Number::ZERO {
            return Err(TxEngineError::CorruptLedgerState(
                "QualityFunction quality rate is 0".into(),
            ));
        }
        Ok(Self {
            m: Number::ZERO,
            b: Number::ONE / rate,
            constant_quality: Some(quality),
        })
    }

    fn amm(bal_in: &STAmount, bal_out: &STAmount, tfee: u16) -> Result<Self, TxEngineError> {
        if bal_in.is_zero() || bal_in.is_negative() || bal_out.is_zero() || bal_out.is_negative() {
            return Err(TxEngineError::CorruptLedgerState(
                "QualityFunction AMM amounts are 0".into(),
            ));
        }
        let cfee = fee_mult(tfee);
        let p_in = Number::from_amount(bal_in);
        let p_out = Number::from_amount(bal_out);
        Ok(Self {
            m: (-cfee) / p_in,
            b: p_out * cfee / p_in,
            constant_quality: None,
        })
    }

    pub(super) fn is_const(&self) -> bool {
        self.constant_quality.is_some()
    }

    pub(super) fn combine(&mut self, qf: &Self) {
        self.m = self.m + self.b * qf.m;
        self.b = self.b * qf.b;
        if !self.m.is_zero() {
            self.constant_quality = None;
        }
    }

    pub(super) fn out_from_avg_q(&self, quality: Quality) -> Result<Option<Number>, TxEngineError> {
        if self.m.is_zero() {
            return Ok(None);
        }
        let q_rate = Number::from_amount(&quality.rate()?);
        if q_rate.is_zero() {
            return Ok(None);
        }
        let inv = Number::ONE.div_round(q_rate, RoundingMode::Upward)?;
        let num = inv.sub_round(self.b, RoundingMode::Upward)?;
        let out = num.div_round(self.m, RoundingMode::Upward)?;
        if out <= Number::ZERO {
            Ok(None)
        } else {
            Ok(Some(out))
        }
    }

    pub(super) fn satisfies_avg_q(
        &self,
        quality: Quality,
        out: Number,
    ) -> Result<bool, TxEngineError> {
        let q_rate = Number::from_amount(&quality.rate()?);
        if q_rate.is_zero() {
            return Ok(false);
        }
        Ok((self.m * out + self.b) >= (Number::ONE / q_rate))
    }
}

#[derive(Debug, Clone)]
pub(super) struct AmmOffer {
    amm_account: AccountId,
    trading_fee: u16,
    fix_amm_v1_1: bool,
    bal_in: STAmount,
    bal_out: STAmount,
    in_amt: STAmount,
    out_amt: STAmount,
    quality: Quality,
    amm_ctx: AmmContext,
}

impl AmmOffer {
    fn limit_out(
        &self,
        limit: &STAmount,
        round_up: bool,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        if self.amm_ctx.multi_path() {
            self.quality
                .ceil_out_strict(&self.in_amt, &self.out_amt, limit, round_up)
        } else {
            let new_in = swap_asset_out(
                &self.bal_in,
                &self.bal_out,
                limit,
                self.trading_fee,
                self.fix_amm_v1_1,
            )?;
            Ok((new_in, *limit))
        }
    }

    fn limit_in(
        &self,
        limit: &STAmount,
        fix_reduced_v2: bool,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        if self.amm_ctx.multi_path() {
            self.quality.ceil_in(
                &self.in_amt,
                &self.out_amt,
                limit,
                !fix_reduced_v2,
                fix_reduced_v2,
            )
        } else {
            let new_out = swap_asset_in(
                &self.bal_in,
                &self.bal_out,
                limit,
                self.trading_fee,
                self.fix_amm_v1_1,
            )?;
            Ok((*limit, new_out))
        }
    }

    pub(super) fn get_quality_func(&self) -> Result<QualityFunction, TxEngineError> {
        if self.amm_ctx.multi_path() {
            QualityFunction::clob_like(self.quality)
        } else {
            QualityFunction::amm(&self.bal_in, &self.bal_out, self.trading_fee)
        }
    }

    fn check_invariant(
        &self,
        consumed_in: &STAmount,
        consumed_out: &STAmount,
    ) -> Result<bool, TxEngineError> {
        if consumed_in > &self.in_amt || consumed_out > &self.out_amt {
            return Ok(false);
        }
        let b_in = Number::from_amount(&self.bal_in);
        let b_out = Number::from_amount(&self.bal_out);
        let product = b_in * b_out;
        let new_in = b_in + Number::from_amount(consumed_in);
        let new_out = b_out - Number::from_amount(consumed_out);
        let new_product = new_in * new_out;
        if new_product >= product {
            return Ok(true);
        }
        let tol = Number::new(1, -7)?;
        Ok(crate::tx::amm_math::within_relative_distance(
            product,
            new_product,
            tol,
        ))
    }
}

#[derive(Debug, Clone)]
pub(super) struct AmmLiquidity {
    amm_account: AccountId,
    trading_fee: u16,
    fix_amm_v1_1: bool,
    pub(super) book_in: Issue,
    pub(super) book_out: Issue,
    initial_balances: (STAmount, STAmount),
    amm_ctx: AmmContext,
}

impl AmmLiquidity {
    pub(super) fn new(
        view: &dyn ReadView,
        amm_account: AccountId,
        trading_fee: u16,
        book_in: Issue,
        book_out: Issue,
        amm_ctx: AmmContext,
    ) -> Result<Self, TxEngineError> {
        let initial_balances = Self::fetch_balances_for(view, &amm_account, &book_in, &book_out)?;
        let fix_amm_v1_1 = view.rules().enabled(&feature_ids::FIX_AM_MV1_1);
        Ok(Self {
            amm_account,
            trading_fee,
            fix_amm_v1_1,
            book_in,
            book_out,
            initial_balances,
            amm_ctx,
        })
    }

    fn fetch_balances_for(
        view: &dyn ReadView,
        amm_account: &AccountId,
        book_in: &Issue,
        book_out: &Issue,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        let mut bal_in = amm_pool_holds(view, amm_account, book_in)?;
        let mut bal_out = amm_pool_holds(view, amm_account, book_out)?;
        if is_issue_frozen_for_acct(view, amm_account, book_in)? {
            bal_in = STAmount::zero_for_issue(*book_in);
        }
        if is_issue_frozen_for_acct(view, amm_account, book_out)? {
            bal_out = STAmount::zero_for_issue(*book_out);
        }
        Ok((bal_in, bal_out))
    }

    fn max_offer(
        &self,
        bal_in: &STAmount,
        bal_out: &STAmount,
    ) -> Result<Option<AmmOffer>, TxEngineError> {
        let pct = Number::new(99, -2)?;
        let out_amt = Number::from_amount(bal_out)
            .mul_round(pct, RoundingMode::ToNearest)?
            .to_stamount(self.book_out, RoundingMode::Downward)?;
        if out_amt.is_zero() || out_amt.is_negative() || &out_amt >= bal_out {
            return Ok(None);
        }
        let in_amt = swap_asset_out(
            bal_in,
            bal_out,
            &out_amt,
            self.trading_fee,
            self.fix_amm_v1_1,
        )?;
        if in_amt.is_zero() || in_amt.is_negative() {
            return Ok(None);
        }
        Ok(Some(AmmOffer {
            amm_account: self.amm_account,
            trading_fee: self.trading_fee,
            fix_amm_v1_1: self.fix_amm_v1_1,
            bal_in: *bal_in,
            bal_out: *bal_out,
            in_amt,
            out_amt,
            quality: Quality::from_amounts(bal_out, bal_in),
            amm_ctx: self.amm_ctx.clone(),
        }))
    }

    fn generate_fib_seq_offer(
        &self,
        bal_in: &STAmount,
        bal_out: &STAmount,
    ) -> Result<Option<(STAmount, STAmount)>, TxEngineError> {
        let init_pct = Number::new(25, -5)?; // 5 / 20000
        let init_in = init_pct
            .mul_round(
                Number::from_amount(&self.initial_balances.0),
                RoundingMode::ToNearest,
            )?
            .to_stamount(self.book_in, RoundingMode::Upward)?;
        let init_out = swap_asset_in(
            &self.initial_balances.0,
            &self.initial_balances.1,
            &init_in,
            self.trading_fee,
            self.fix_amm_v1_1,
        )?;
        let iters = self.amm_ctx.cur_iters();
        if iters == 0 {
            if init_in.is_zero() || init_out.is_zero() {
                return Ok(None);
            }
            return Ok(Some((init_in, init_out)));
        }
        let idx = usize::from(iters - 1);
        if idx >= K_FIB_SEQ.len() {
            return Ok(None);
        }
        let fib = Number::from_u64(u64::from(K_FIB_SEQ[idx]));
        let cur_out = Number::from_amount(&init_out)
            .mul_round(fib, RoundingMode::ToNearest)?
            .to_stamount(self.book_out, RoundingMode::Downward)?;
        if cur_out.is_zero() || &cur_out >= bal_out {
            return Ok(None);
        }
        let cur_in = swap_asset_out(
            bal_in,
            bal_out,
            &cur_out,
            self.trading_fee,
            self.fix_amm_v1_1,
        )?;
        if cur_in.is_zero() || cur_in.is_negative() {
            return Ok(None);
        }
        Ok(Some((cur_in, cur_out)))
    }

    fn get_offer(
        &self,
        view: &dyn ReadView,
        clob_quality: Option<Quality>,
    ) -> Result<Option<AmmOffer>, TxEngineError> {
        if self.amm_ctx.max_iters_reached() {
            return Ok(None);
        }
        let (bal_in, bal_out) =
            Self::fetch_balances_for(view, &self.amm_account, &self.book_in, &self.book_out)?;
        if bal_in.is_zero() || bal_in.is_negative() || bal_out.is_zero() || bal_out.is_negative() {
            return Ok(None);
        }
        let spot_q = Quality::from_amounts(&bal_out, &bal_in);
        if let Some(cq) = clob_quality {
            let tol = Number::new(1, -7)?;
            if !spot_q.is_better_than(cq) || spot_q.within_relative_distance(cq, tol)? {
                return Ok(None);
            }
        }
        let offer = match (|| -> Result<Option<AmmOffer>, TxEngineError> {
            if self.amm_ctx.multi_path() {
                let Some((in_amt, out_amt)) = self.generate_fib_seq_offer(&bal_in, &bal_out)?
                else {
                    return Ok(None);
                };
                let q = Quality::from_amounts(&out_amt, &in_amt);
                if let Some(cq) = clob_quality {
                    if !q.is_at_least(cq) {
                        return Ok(None);
                    }
                }
                return Ok(Some(AmmOffer {
                    amm_account: self.amm_account,
                    trading_fee: self.trading_fee,
                    fix_amm_v1_1: self.fix_amm_v1_1,
                    bal_in,
                    bal_out,
                    in_amt,
                    out_amt,
                    quality: q,
                    amm_ctx: self.amm_ctx.clone(),
                }));
            }
            let Some(cq) = clob_quality else {
                return self.max_offer(&bal_in, &bal_out);
            };
            let cq_rate = cq.rate()?;
            if let Some((in_amt, out_amt)) = change_spot_price_quality(
                &bal_in,
                &bal_out,
                cq.0,
                &cq_rate,
                self.trading_fee,
                self.fix_amm_v1_1,
            )? {
                return Ok(Some(AmmOffer {
                    amm_account: self.amm_account,
                    trading_fee: self.trading_fee,
                    fix_amm_v1_1: self.fix_amm_v1_1,
                    bal_in,
                    bal_out,
                    in_amt,
                    out_amt,
                    quality: Quality::from_amounts(&out_amt, &in_amt),
                    amm_ctx: self.amm_ctx.clone(),
                }));
            }
            if view.rules().enabled(&feature_ids::FIX_AM_MV1_2) {
                if let Some(max_amm) = self.max_offer(&bal_in, &bal_out)? {
                    // Match `rippled` `AMMLiquidity::getOffer`: compare `Quality{maxAMMOffer->amount()}`
                    // (actual swap amounts including trading fee), NOT `max_amm.quality` (spot balances).
                    let max_amm_q = Quality::from_amounts(&max_amm.out_amt, &max_amm.in_amt);
                    if max_amm_q.is_better_than(cq) {
                        return Ok(Some(max_amm));
                    }
                }
            }
            Ok(None)
        })() {
            Ok(o) => o,
            Err(TxEngineError::Codec(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        if let Some(ofr) = offer {
            if !ofr.in_amt.is_zero()
                && !ofr.in_amt.is_negative()
                && !ofr.out_amt.is_zero()
                && !ofr.out_amt.is_negative()
            {
                return Ok(Some(ofr));
            }
        }
        Ok(None)
    }
}

pub(super) enum ActiveOffer {
    Clob {
        offer_key: Hash256,
        offer_sle: STObject,
        quality: Quality,
        in_amt: STAmount,
        out_amt: STAmount,
        funded: bool,
    },
    Amm(AmmOffer),
}

impl ActiveOffer {
    fn owner(&self) -> AccountId {
        match self {
            Self::Clob { offer_sle, .. } => offer_sle
                .get_account(&sf::ACCOUNT)
                .unwrap_or(AccountId::ZERO),
            Self::Amm(a) => a.amm_account,
        }
    }

    fn quality(&self) -> Quality {
        match self {
            Self::Clob { quality, .. } => *quality,
            Self::Amm(a) => a.quality,
        }
    }

    fn is_funded(&self) -> bool {
        match self {
            Self::Clob { funded, .. } => *funded,
            Self::Amm(_) => true,
        }
    }

    fn is_amm(&self) -> bool {
        matches!(self, Self::Amm(_))
    }

    fn adjust_rates(&self, ofr_in_rate: u32, ofr_out_rate: u32) -> (u32, u32) {
        match self {
            Self::Clob { .. } => (ofr_in_rate, ofr_out_rate),
            Self::Amm(_) => (ofr_in_rate, QUALITY_ONE),
        }
    }

    fn limit_out(
        &self,
        in_amt: &STAmount,
        out_amt: &STAmount,
        limit: &STAmount,
        round_up: bool,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        match self {
            Self::Clob { quality, .. } => quality.ceil_out_strict(in_amt, out_amt, limit, round_up),
            Self::Amm(a) => a.limit_out(limit, round_up),
        }
    }

    fn limit_in(
        &self,
        in_amt: &STAmount,
        out_amt: &STAmount,
        limit: &STAmount,
        fix_reduced_v2: bool,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        match self {
            Self::Clob { quality, .. } => {
                quality.ceil_in(in_amt, out_amt, limit, !fix_reduced_v2, fix_reduced_v2)
            }
            Self::Amm(a) => a.limit_in(limit, fix_reduced_v2),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct BookStep {
    pub(super) book_in: Issue,
    pub(super) book_out: Issue,
    pub(super) domain: Option<Hash256>,
    pub(super) strand_src: AccountId,
    pub(super) strand_dst: AccountId,
    pub(super) strand_deliver: Issue,
    pub(super) owner_pays_transfer_fee: bool,
    pub(super) offer_crossing: OfferCrossing,
    pub(super) default_path: bool,
    pub(super) has_prev_step: bool,
    pub(super) quality_threshold: Option<Quality>,
    pub(super) max_in: Option<u64>,
    pub(super) amm_ctx: AmmContext,
    pub(super) amm_liquidity: Option<AmmLiquidity>,
    pub(super) inactive: bool,
    pub(super) offers_used: u32,
    pub(super) cache_in: Option<STAmount>,
    pub(super) cache_out: Option<STAmount>,
    pub(super) fatal_ter: Option<TER>,
}

impl PartialEq for BookStep {
    fn eq(&self, other: &Self) -> bool {
        self.book_in == other.book_in
            && self.book_out == other.book_out
            && self.domain == other.domain
    }
}

pub(super) fn can_mpt_trade_issue(
    view: &dyn ReadView,
    issue: &Issue,
) -> Result<bool, TxEngineError> {
    match issue {
        Issue::Mpt { mpt_id } => Ok(can_mpt_trade(view, mpt_id)?.is_tes_success()),
        _ => Ok(true),
    }
}

impl BookStep {
    fn book_base(&self) -> Keylet {
        Keylet::book(&self.book_in, &self.book_out, self.domain)
    }

    fn book_rate(&self, view: &dyn ReadView, issue: &Issue) -> Result<u32, TxEngineError> {
        match issue {
            Issue::Xrp => Ok(QUALITY_ONE),
            Issue::Iou { issuer, .. } => {
                if *issuer == self.strand_dst {
                    Ok(QUALITY_ONE)
                } else {
                    transfer_rate(view, issuer)
                }
            }
            Issue::Mpt { mpt_id } => {
                let issuer = AccountId::from_slice(&mpt_id[4..24])?;
                if *issue == self.strand_deliver && issuer == self.strand_dst {
                    Ok(QUALITY_ONE)
                } else {
                    Ok(u32::try_from(mpt_transfer_rate(view, mpt_id)?).unwrap_or(u32::MAX))
                }
            }
        }
    }

    fn quality_threshold_for(&self, lob_q: Quality) -> Option<Quality> {
        if self.offer_crossing != OfferCrossing::No
            && self
                .amm_liquidity
                .as_ref()
                .is_some_and(|a| !a.amm_ctx.multi_path())
            && self
                .quality_threshold
                .is_some_and(|qt| qt.is_better_than(lob_q))
        {
            None
        } else {
            Some(lob_q)
        }
    }

    fn get_amm_offer(
        &self,
        view: &dyn ReadView,
        clob_quality: Option<Quality>,
    ) -> Result<Option<AmmOffer>, TxEngineError> {
        if self.domain.is_some() && view.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0) {
            return Ok(None);
        }
        if let Some(ref amm) = self.amm_liquidity {
            amm.get_offer(view, clob_quality)
        } else {
            Ok(None)
        }
    }

    fn tip_quality(&self, view: &dyn ReadView) -> Result<Option<Quality>, TxEngineError> {
        let base = self.book_base();
        let end = Keylet::next(&base).key;
        let mut cursor = base.key;
        while let Some(dir_key) = view.succ(&cursor, Some(&end)) {
            if dir_first(view, dir_key)?.is_some() {
                return Ok(Some(Quality(Keylet::get_quality(&dir_key))));
            }
            cursor = dir_key;
        }
        Ok(None)
    }

    fn tip_offer(
        &self,
        view: &dyn ReadView,
    ) -> Result<Option<(Quality, OfferType, Option<AmmOffer>)>, TxEngineError> {
        let lob_q = self.tip_quality(view)?;
        let qt = lob_q.and_then(|q| self.quality_threshold_for(q));
        if let Some(amm_ofr) = self.get_amm_offer(view, qt)? {
            if lob_q.is_none_or(|lq| amm_ofr.quality.is_better_than(lq)) {
                return Ok(Some((amm_ofr.quality, OfferType::Amm, Some(amm_ofr))));
            }
        }
        Ok(lob_q.map(|q| (q, OfferType::Clob, None)))
    }

    fn adjust_quality_with_fees(
        &self,
        v: &dyn ReadView,
        ofr_q: Quality,
        prev_dir: DebtDirection,
        offer_type: OfferType,
    ) -> Result<Quality, TxEngineError> {
        if self.offer_crossing == OfferCrossing::No {
            let tr_in = if prev_dir == DebtDirection::Redeems {
                self.book_rate(v, &self.book_in)?
            } else {
                QUALITY_ONE
            };
            let tr_out = if self.owner_pays_transfer_fee && offer_type == OfferType::Clob {
                self.book_rate(v, &self.book_out)?
            } else {
                QUALITY_ONE
            };
            let tr_out_amt = STAmount::xrp(u64::from(tr_out))?;
            let tr_in_amt = STAmount::xrp(u64::from(tr_in))?;
            let q1 = Quality::from_amounts(&tr_out_amt, &tr_in_amt);
            Quality::composed(q1, ofr_q)
        } else if offer_type == OfferType::Clob
            || self
                .amm_liquidity
                .as_ref()
                .is_some_and(|a| a.amm_ctx.multi_path())
        {
            Ok(ofr_q)
        } else {
            let tr_in = if prev_dir == DebtDirection::Redeems {
                self.book_rate(v, &self.book_in)?
            } else {
                QUALITY_ONE
            };
            let tr_out_amt = STAmount::xrp(u64::from(QUALITY_ONE))?;
            let tr_in_amt = STAmount::xrp(u64::from(tr_in))?;
            let q1 = Quality::from_amounts(&tr_out_amt, &tr_in_amt);
            Quality::composed(q1, ofr_q)
        }
    }

    fn adjusted_tip_quality(
        &self,
        view: &dyn ReadView,
        tip_q: Quality,
        prev_dir: DebtDirection,
        offer_type: OfferType,
    ) -> Result<Option<Quality>, TxEngineError> {
        match self.adjust_quality_with_fees(view, tip_q, prev_dir, offer_type) {
            Ok(q) => Ok(Some(q)),
            Err(TxEngineError::Codec(_))
                if view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0) =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    pub(super) fn quality_upper_bound(
        &self,
        view: &dyn ReadView,
        prev_dir: DebtDirection,
    ) -> Result<(Option<Quality>, DebtDirection), TxEngineError> {
        let dir = if self.owner_pays_transfer_fee {
            DebtDirection::Issues
        } else {
            DebtDirection::Redeems
        };
        let Some((tip_q, offer_type, _)) = self.tip_offer(view)? else {
            return Ok((None, dir));
        };
        let q = self.adjusted_tip_quality(view, tip_q, prev_dir, offer_type)?;
        Ok((q, dir))
    }

    pub(super) fn get_quality_func(
        &self,
        view: &dyn ReadView,
        prev_dir: DebtDirection,
    ) -> Result<(Option<QualityFunction>, DebtDirection), TxEngineError> {
        let dir = if self.owner_pays_transfer_fee {
            DebtDirection::Issues
        } else {
            DebtDirection::Redeems
        };
        let Some((tip_q, offer_type, amm_opt)) = self.tip_offer(view)? else {
            return Ok((None, dir));
        };
        if let Some(amm_ofr) = amm_opt {
            let qf_inner = amm_ofr.get_quality_func()?;
            if !qf_inner.is_const() {
                let q_one = Quality::one();
                let Some(q_adj) =
                    self.adjusted_tip_quality(view, q_one, prev_dir, OfferType::Amm)?
                else {
                    return Ok((None, dir));
                };
                if q_adj == q_one {
                    return Ok((Some(qf_inner), dir));
                }
                let mut qf = QualityFunction::clob_like(q_adj)?;
                qf.combine(&qf_inner);
                return Ok((Some(qf), dir));
            }
            let Some(q) = self.adjusted_tip_quality(view, tip_q, prev_dir, OfferType::Amm)? else {
                return Ok((None, dir));
            };
            return Ok((Some(QualityFunction::clob_like(q)?), dir));
        }
        let Some(q) = self.adjusted_tip_quality(view, tip_q, prev_dir, offer_type)? else {
            return Ok((None, dir));
        };
        Ok((Some(QualityFunction::clob_like(q)?), dir))
    }

    fn get_ofr_in_rate(
        &self,
        prev_direct_src: Option<AccountId>,
        owner: &AccountId,
        tr_in: u32,
    ) -> u32 {
        if self.offer_crossing != OfferCrossing::No && prev_direct_src == Some(*owner) {
            QUALITY_ONE
        } else {
            tr_in
        }
    }

    fn get_ofr_out_rate(&self, prev_is_book: bool, owner: &AccountId, tr_out: u32) -> u32 {
        if self.offer_crossing != OfferCrossing::No && prev_is_book && *owner == self.strand_dst {
            QUALITY_ONE
        } else {
            tr_out
        }
    }

    fn send_asset(
        &self,
        sb: &mut PaymentSandbox<'_>,
        from: &AccountId,
        to: &AccountId,
        issue: &Issue,
        amount: &STAmount,
    ) -> Result<TER, TxEngineError> {
        if amount.is_zero() || from == to {
            return Ok(TER::TesSuccess);
        }
        match issue {
            Issue::Xrp => direct_send_no_fee(sb, from, to, amount),
            Issue::Iou { .. } => {
                let amt = with_issue(*amount, *issue);
                ripple_credit(sb, from, to, &amt)
            }
            Issue::Mpt { mpt_id } => mpt_send_with_opts(
                sb,
                from,
                to,
                mpt_id,
                amount.mantissa(),
                self.has_prev_step,
                true,
            ),
        }
    }

    fn check_mpt_dex(
        &self,
        view: &dyn ReadView,
        owner: &AccountId,
        prev_is_book: bool,
    ) -> Result<bool, TxEngineError> {
        if !can_mpt_trade_issue(view, &self.book_in)? || !can_mpt_trade_issue(view, &self.book_out)?
        {
            return Ok(false);
        }
        if let Issue::Mpt { mpt_id } = self.book_in {
            if self.has_prev_step
                && owner.as_bytes() != &mpt_id[4..24]
                && !prev_is_book
                && !can_mpt_transfer(view, &mpt_id, owner, owner)?.is_tes_success()
            {
                return Ok(false);
            }
        }
        if let Issue::Mpt { mpt_id } = self.book_out {
            if !(self.strand_deliver == self.book_out
                && self.strand_dst.as_bytes() == &mpt_id[4..24])
                && owner.as_bytes() != &mpt_id[4..24]
                && !can_mpt_transfer(view, &mpt_id, owner, owner)?.is_tes_success()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn book_tip_next(
        sb: &mut PaymentSandbox<'_>,
        book_cursor: &mut Hash256,
        book_end: &Hash256,
    ) -> Result<Option<BookTipEntry>, TxEngineError> {
        while let Some(dir_key) = sb.succ(book_cursor, Some(book_end)) {
            if let Some((page_num, offer_key)) = dir_first(sb, dir_key)? {
                let offer_sle = sb.peek(&Keylet::offer_by_key(offer_key))?;
                let qual = Quality(Keylet::get_quality(&dir_key));
                *book_cursor = decrement_u256(dir_key);
                return Ok(Some(BookTipEntry {
                    dir_key,
                    page_num,
                    quality: qual,
                    offer_key,
                    offer_sle,
                }));
            }
            *book_cursor = dir_key;
        }
        Ok(None)
    }

    pub(super) fn should_rm_small_increased_q_offer(
        ofr_in: &STAmount,
        ofr_out: &STAmount,
        tip_q: Quality,
        owner: &AccountId,
        book_out: &Issue,
        owner_funds: &STAmount,
    ) -> Result<bool, TxEngineError> {
        if !ofr_in.is_integral() && ofr_out.is_integral() {
            return Ok(false);
        }
        if !ofr_in.is_integral() && !ofr_out.is_integral() && ofr_in >= ofr_out {
            return Ok(false);
        }
        let issuer_unlimited = match book_out {
            Issue::Iou { issuer, .. } => owner == issuer,
            _ => false,
        };
        let (eff_in, eff_out) = if !issuer_unlimited && owner_funds < ofr_out {
            tip_q.ceil_out_strict(ofr_in, ofr_out, owner_funds, false)?
        } else {
            (*ofr_in, *ofr_out)
        };
        if eff_in.is_zero() || eff_in.is_negative() || eff_out.is_zero() || eff_out.is_negative() {
            return Ok(true);
        }
        let min_pos = if ofr_in.is_native() {
            STAmount::xrp(1)?
        } else if let STAmount::Mpt { mpt_id, .. } = *ofr_in {
            STAmount::Mpt {
                value: 1,
                negative: false,
                mpt_id,
            }
        } else {
            STAmount::iou_from_u64(
                xrpl_codec::MIN_IOU_MANTISSA,
                i32::from(xrpl_codec::MIN_IOU_EXP),
                false,
                ofr_in.currency().unwrap_or(Currency::NO_CURRENCY),
                ofr_in.issue().issuer_or_zero(),
            )?
        };
        if eff_in > min_pos {
            return Ok(false);
        }
        let eff_q = Quality::from_amounts(&eff_out, &eff_in);
        Ok(!eff_q.is_at_least(tip_q))
    }

    #[allow(clippy::too_many_arguments)]
    fn next_clob_offer(
        &self,
        sb: &mut PaymentSandbox<'_>,
        af_view: &PaymentSandbox<'_>,
        ofrs_to_rm: &mut Vec<Hash256>,
        pending_delete: &mut Option<(Hash256, STObject)>,
        book_cursor: &mut Hash256,
        book_end: &Hash256,
        offers_used: &mut u32,
        raw_tip_quality: &mut Option<Quality>,
        fatal_ter: &mut Option<TER>,
    ) -> Result<Option<(ActiveOffer, Option<STAmount>)>, TxEngineError> {
        loop {
            if let Some((del_key, del_sle)) = pending_delete.take() {
                let ter = offer_delete(sb, del_key, del_sle)?;
                if !ter.is_tes_success() {
                    *fatal_ter = Some(ter);
                    return Ok(None);
                }
            }

            let Some(BookTipEntry {
                dir_key,
                page_num,
                quality: tip_q,
                offer_key,
                offer_sle: maybe_offer_sle,
            }) = Self::book_tip_next(sb, book_cursor, book_end)?
            else {
                return Ok(None);
            };

            if raw_tip_quality.is_none() {
                *raw_tip_quality = Some(tip_q);
            }

            if *offers_used >= K_MAX_OFFERS_PER_STEP {
                return Ok(None);
            }
            *offers_used = offers_used.saturating_add(1);

            let Some(offer_sle) = maybe_offer_sle else {
                let _ = crate::directory::dir_remove(
                    sb,
                    &Keylet::new(dir_key, LedgerEntryType::DirectoryNode),
                    page_num,
                    &offer_key,
                    false,
                )?;
                continue;
            };

            if let Some(exp) = offer_sle.get_u32(&sf::EXPIRATION) {
                if exp <= sb.parent_close_time() {
                    ofrs_to_rm.push(offer_key);
                    *pending_delete = Some((offer_key, offer_sle));
                    continue;
                }
            }

            let (Some(ofr_in), Some(ofr_out)) = (
                offer_sle.get_amount(&sf::TAKER_PAYS),
                offer_sle.get_amount(&sf::TAKER_GETS),
            ) else {
                ofrs_to_rm.push(offer_key);
                *pending_delete = Some((offer_key, offer_sle));
                continue;
            };

            if ofr_in.is_zero()
                || ofr_in.is_negative()
                || ofr_out.is_zero()
                || ofr_out.is_negative()
            {
                ofrs_to_rm.push(offer_key);
                *pending_delete = Some((offer_key, offer_sle));
                continue;
            }

            let Some(owner) = offer_sle.get_account(&sf::ACCOUNT) else {
                ofrs_to_rm.push(offer_key);
                *pending_delete = Some((offer_key, offer_sle));
                continue;
            };

            match self.book_in {
                Issue::Iou { currency, issuer } => {
                    if is_deep_frozen(sb, &owner, &currency, &issuer)? {
                        ofrs_to_rm.push(offer_key);
                        *pending_delete = Some((offer_key, offer_sle));
                        continue;
                    }
                }
                Issue::Mpt { mpt_id } => {
                    if is_mpt_frozen(sb, &owner, &mpt_id)? {
                        ofrs_to_rm.push(offer_key);
                        *pending_delete = Some((offer_key, offer_sle));
                        continue;
                    }
                }
                Issue::Xrp => {}
            }

            if let Some(dom) = self.domain {
                if sb.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0)
                    && offer_sle.get_h256(&sf::DOMAIN_ID) != Some(dom)
                {
                    return Err(TxEngineError::CorruptLedgerState(
                        "Offer domain mismatch".into(),
                    ));
                }
                if (!sb.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0) || self.domain.is_some())
                    && offer_sle.contains(&sf::DOMAIN_ID)
                    && !offer_in_domain(sb, &offer_sle, dom)?
                {
                    ofrs_to_rm.push(offer_key);
                    *pending_delete = Some((offer_key, offer_sle));
                    continue;
                }
            } else if !sb.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0)
                && offer_sle.contains(&sf::DOMAIN_ID)
            {
                if let Some(dom) = offer_sle.get_h256(&sf::DOMAIN_ID) {
                    if !offer_in_domain(sb, &offer_sle, dom)? {
                        ofrs_to_rm.push(offer_key);
                        *pending_delete = Some((offer_key, offer_sle));
                        continue;
                    }
                }
            }

            let is_iou_issuer =
                matches!(self.book_out, Issue::Iou { issuer, .. } if issuer == owner);
            let owner_funds = if is_iou_issuer {
                ofr_out
            } else {
                account_funds(sb, &owner, &ofr_out, FreezeHandling::ZeroIfFrozen)?
            };

            if !is_iou_issuer && (owner_funds.is_zero() || owner_funds.is_negative()) {
                let orig_funds =
                    account_funds(af_view, &owner, &ofr_out, FreezeHandling::ZeroIfFrozen)?;
                if orig_funds == owner_funds {
                    ofrs_to_rm.push(offer_key);
                }
                *pending_delete = Some((offer_key, offer_sle));
                continue;
            }

            if sb
                .rules()
                .enabled(&feature_ids::FIX_RM_SMALL_INCREASED_Q_OFFERS)
                && Self::should_rm_small_increased_q_offer(
                    &ofr_in,
                    &ofr_out,
                    tip_q,
                    &owner,
                    &self.book_out,
                    &owner_funds,
                )?
            {
                let orig_funds = if is_iou_issuer {
                    ofr_out
                } else {
                    account_funds(af_view, &owner, &ofr_out, FreezeHandling::ZeroIfFrozen)?
                };
                if orig_funds == owner_funds {
                    ofrs_to_rm.push(offer_key);
                }
                *pending_delete = Some((offer_key, offer_sle));
                continue;
            }

            return Ok(Some((
                ActiveOffer::Clob {
                    offer_key,
                    offer_sle,
                    quality: tip_q,
                    in_amt: ofr_in,
                    out_amt: ofr_out,
                    funded: is_iou_issuer,
                },
                if is_iou_issuer {
                    None
                } else {
                    Some(owner_funds)
                },
            )));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn for_each_offer<F>(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        af_view: &PaymentSandbox<'_>,
        prev_step_dir: DebtDirection,
        prev_direct_src: Option<AccountId>,
        prev_is_book: bool,
        ofrs_to_rm: &mut Vec<Hash256>,
        mut callback: F,
    ) -> Result<(), TxEngineError>
    where
        F: FnMut(
            &mut PaymentSandbox<'_>,
            &mut ActiveOffer,
            Quality,
            STAmount,
            STAmount,
            STAmount,
            STAmount,
            STAmount,
            u32,
            u32,
        ) -> Result<(bool, bool), TxEngineError>,
    {
        let tr_in = if prev_step_dir == DebtDirection::Redeems {
            self.book_rate(sb, &self.book_in)?
        } else {
            QUALITY_ONE
        };
        let tr_out = if self.owner_pays_transfer_fee {
            self.book_rate(sb, &self.book_out)?
        } else {
            QUALITY_ONE
        };
        let is_mpt_in = matches!(self.book_in, Issue::Mpt { .. });
        let is_mpt_out = matches!(self.book_out, Issue::Mpt { .. });
        let mpt_v2 = sb.rules().enabled(&feature_ids::MP_TOKENS_V2);
        let fix_350 = sb.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0);
        let fix_reduced_v2 = sb.rules().enabled(&feature_ids::FIX_REDUCED_OFFERS_V2);

        let base = self.book_base();
        let book_end = Keylet::next(&base).key;
        let mut book_cursor = base.key;

        let strands_ranked = self.amm_ctx.multi_path() && fix_350;
        let mut step_ofrs_to_rm: Vec<Hash256> = Vec::new();
        let mut pending_delete: Option<(Hash256, STObject)> = None;
        let mut offer_attempted = false;
        let mut ofr_q: Option<Quality> = None;
        let mut ranked_q: Option<Quality> = None;
        let mut raw_tip_quality: Option<Quality> = None;
        let mut offers_used: u32 = 0;

        let mut exec_offer = |sb: &mut PaymentSandbox<'_>,
                              ofrs_to_rm: &mut Vec<Hash256>,
                              pending_delete: &mut Option<(Hash256, STObject)>,
                              mut offer: ActiveOffer,
                              owner_funds_opt: Option<STAmount>|
         -> Result<bool, TxEngineError> {
            let owner = offer.owner();
            let tip_q = offer.quality();

            match ofr_q {
                None => {
                    ofr_q = Some(tip_q);
                    if ranked_q.is_none() {
                        ranked_q = ofr_q;
                    }
                }
                Some(q) if q != tip_q => return Ok(false),
                _ => {}
            }

            if self.offer_crossing != OfferCrossing::No
                && self.default_path
                && self
                    .quality_threshold
                    .is_some_and(|qt| tip_q.is_at_least(qt))
                && self.strand_src == owner
                && self.strand_dst == owner
            {
                if let ActiveOffer::Clob {
                    offer_key,
                    offer_sle,
                    ..
                } = offer
                {
                    ofrs_to_rm.push(offer_key);
                    *pending_delete = Some((offer_key, offer_sle));
                }
                if !offer_attempted {
                    ofr_q = None;
                }
                return Ok(true);
            }

            {
                let apply_view: &dyn ReadView = if mpt_v2 { sb } else { af_view };
                let auth_ok = match self.book_in {
                    Issue::Xrp => true,
                    Issue::Iou { .. } => check_require_auth_iou(apply_view, &self.book_in, &owner)?,
                    Issue::Mpt { mpt_id } => {
                        is_mpt_authorized(apply_view, &owner, &mpt_id, true)?.is_tes_success()
                    }
                };
                if !auth_ok || !self.check_mpt_dex(sb, &owner, prev_is_book)? {
                    if let ActiveOffer::Clob {
                        offer_key,
                        offer_sle,
                        ..
                    } = offer
                    {
                        ofrs_to_rm.push(offer_key);
                        *pending_delete = Some((offer_key, offer_sle));
                    }
                    if !offer_attempted {
                        ofr_q = None;
                    }
                    return Ok(true);
                }
            }

            if self.offer_crossing != OfferCrossing::No
                && self.default_path
                && self
                    .quality_threshold
                    .is_some_and(|qt| !tip_q.is_at_least(qt))
            {
                return Ok(false);
            }

            let (ofr_in_rate, ofr_out_rate) = offer.adjust_rates(
                self.get_ofr_in_rate(prev_direct_src, &owner, tr_in),
                self.get_ofr_out_rate(prev_is_book, &owner, tr_out),
            );

            let (ofr_in, ofr_out) = match &offer {
                ActiveOffer::Clob {
                    in_amt, out_amt, ..
                } => (*in_amt, *out_amt),
                ActiveOffer::Amm(a) => (a.in_amt, a.out_amt),
            };

            let mut adj_ofr_in = ofr_in;
            let mut adj_ofr_out = ofr_out;
            let cap_in_mpt = self.has_prev_step
                && self.max_in.is_some()
                && owner != self.book_in.issuer_or_zero();
            let capped_in = if cap_in_mpt {
                let m = self.max_in.expect("checked");
                if adj_ofr_in.mantissa() > m {
                    if let Issue::Mpt { mpt_id } = self.book_in {
                        STAmount::mpt(m, false, mpt_id)?
                    } else {
                        adj_ofr_in
                    }
                } else {
                    adj_ofr_in
                }
            } else {
                adj_ofr_in
            };

            let stp_in_res = multiply_rate(&capped_in, ofr_in_rate, true);
            let mut stp_in = match stp_in_res {
                Ok(v) => v,
                Err(TxEngineError::Codec(_)) if (mpt_v2 || fix_350) && !offer.is_amm() => {
                    if let ActiveOffer::Clob {
                        offer_key,
                        offer_sle,
                        ..
                    } = offer
                    {
                        ofrs_to_rm.push(offer_key);
                        *pending_delete = Some((offer_key, offer_sle));
                    }
                    if !offer_attempted {
                        ofr_q = None;
                    }
                    return Ok(true);
                }
                Err(e) => return Err(e),
            };
            let mut stp_out = adj_ofr_out;

            let gross_out_res = multiply_rate(&adj_ofr_out, ofr_out_rate, is_mpt_out);
            let (mut owner_gives, gross_ok) = match gross_out_res {
                Ok(g) => (g, true),
                Err(_) if is_mpt_out => (adj_ofr_out, false),
                Err(e) => return Err(e),
            };

            if !offer.is_funded() {
                let owner_funds = owner_funds_opt.expect("clob unfunded check");
                if !gross_ok || owner_funds < owner_gives {
                    owner_gives = owner_funds;
                    stp_out = divide_rate(&owner_gives, ofr_out_rate, false)?;
                    (adj_ofr_in, adj_ofr_out) =
                        offer.limit_out(&adj_ofr_in, &adj_ofr_out, &stp_out, false)?;
                    stp_out = adj_ofr_out;
                    let capped_again = if cap_in_mpt {
                        let m = self.max_in.expect("checked");
                        if adj_ofr_in.mantissa() > m {
                            if let Issue::Mpt { mpt_id } = self.book_in {
                                STAmount::mpt(m, false, mpt_id)?
                            } else {
                                adj_ofr_in
                            }
                        } else {
                            adj_ofr_in
                        }
                    } else {
                        adj_ofr_in
                    };
                    stp_in = multiply_rate(&capped_again, ofr_in_rate, true)?;
                    if mpt_v2
                        && (stp_out.is_zero()
                            || stp_out.is_negative()
                            || adj_ofr_in.is_zero()
                            || adj_ofr_in.is_negative())
                    {
                        if let ActiveOffer::Clob {
                            offer_key,
                            offer_sle,
                            ..
                        } = offer
                        {
                            ofrs_to_rm.push(offer_key);
                            *pending_delete = Some((offer_key, offer_sle));
                        }
                        return Ok(true);
                    }
                    if is_mpt_out {
                        owner_gives = multiply_rate(&stp_out, ofr_out_rate, true)?;
                    }
                }
            }

            let mut offer_capped = false;
            if is_mpt_in {
                if let Issue::Mpt { mpt_id } = self.book_in {
                    let issuer = AccountId::from_slice(&mpt_id[4..24])?;
                    if owner != issuer {
                        if !self.has_prev_step {
                            let avail = account_holds_mpt(
                                sb,
                                &issuer,
                                &mpt_id,
                                FreezeHandling::IgnoreFreeze,
                                false,
                                SpendableHandling::FullBalance,
                            )?;
                            if avail.is_zero() || avail.is_negative() {
                                return Ok(false);
                            }
                            if stp_in > avail {
                                let lim = Self::limit_step_in(
                                    &offer,
                                    adj_ofr_in,
                                    adj_ofr_out,
                                    ofr_in_rate,
                                    ofr_out_rate,
                                    avail,
                                    fix_reduced_v2,
                                    is_mpt_out,
                                )?;
                                adj_ofr_in = lim.0;
                                adj_ofr_out = lim.1;
                                stp_in = lim.2;
                                stp_out = lim.3;
                                owner_gives = lim.4;
                                offer_capped = true;
                            }
                        } else if let Some(max_in_u64) = self.max_in {
                            if adj_ofr_in.mantissa() > max_in_u64 {
                                let cap_amt = STAmount::mpt(max_in_u64, false, mpt_id)?;
                                let (ni, no) = offer.limit_in(
                                    &adj_ofr_in,
                                    &adj_ofr_out,
                                    &cap_amt,
                                    fix_reduced_v2,
                                )?;
                                adj_ofr_in = ni;
                                adj_ofr_out = no;
                                stp_out = adj_ofr_out;
                                owner_gives =
                                    multiply_rate(&adj_ofr_out, ofr_out_rate, is_mpt_out)?;
                                stp_in = multiply_rate(&adj_ofr_in, ofr_in_rate, true)?;
                                offer_capped = true;
                            }
                        }
                    }
                }
            }

            if mpt_v2 && (adj_ofr_out.is_zero() || adj_ofr_out.is_negative()) {
                return Ok(false);
            }

            if strands_ranked && ofr_q != ranked_q && !ofrs_to_rm.is_empty() {
                return Ok(false);
            }

            offer_attempted = true;
            let (mut continue_stepping, fully_consumed) = callback(
                sb,
                &mut offer,
                tip_q,
                adj_ofr_in,
                adj_ofr_out,
                stp_in,
                stp_out,
                owner_gives,
                ofr_in_rate,
                ofr_out_rate,
            )?;

            if offer_capped && !fully_consumed {
                continue_stepping = false;
            }
            if fully_consumed || continue_stepping {
                if let ActiveOffer::Clob {
                    offer_key,
                    offer_sle,
                    ..
                } = offer
                {
                    *pending_delete = Some((offer_key, offer_sle));
                }
            }
            Ok(continue_stepping)
        };

        let mut fatal_ter = None;
        let first_clob = self.next_clob_offer(
            sb,
            af_view,
            &mut step_ofrs_to_rm,
            &mut pending_delete,
            &mut book_cursor,
            &book_end,
            &mut offers_used,
            &mut raw_tip_quality,
            &mut fatal_ter,
        )?;
        if fatal_ter.is_some() {
            ofrs_to_rm.extend(step_ofrs_to_rm);
            self.fatal_ter = fatal_ter;
            return Ok(());
        }

        if let Some((clob0, funds0)) = first_clob {
            let stale_tip = strands_ranked
                && !step_ofrs_to_rm.is_empty()
                && raw_tip_quality.is_some_and(|rq| rq != clob0.quality());
            if stale_tip {
                if self.domain.is_none() {
                    let qt = raw_tip_quality.and_then(|q| self.quality_threshold_for(q));
                    if let Some(amm_ofr) = self.get_amm_offer(sb, qt)? {
                        let _ = exec_offer(
                            sb,
                            &mut step_ofrs_to_rm,
                            &mut pending_delete,
                            ActiveOffer::Amm(amm_ofr),
                            None,
                        )?;
                    }
                }
            } else {
                let mut keep_going = true;
                if self.domain.is_none() {
                    let qt = self.quality_threshold_for(clob0.quality());
                    if let Some(amm_ofr) = self.get_amm_offer(sb, qt)? {
                        keep_going = exec_offer(
                            sb,
                            &mut step_ofrs_to_rm,
                            &mut pending_delete,
                            ActiveOffer::Amm(amm_ofr),
                            None,
                        )?;
                    }
                }
                if keep_going
                    && exec_offer(sb, &mut step_ofrs_to_rm, &mut pending_delete, clob0, funds0)?
                {
                    while let Some((clob, funds)) = self.next_clob_offer(
                        sb,
                        af_view,
                        &mut step_ofrs_to_rm,
                        &mut pending_delete,
                        &mut book_cursor,
                        &book_end,
                        &mut offers_used,
                        &mut raw_tip_quality,
                        &mut fatal_ter,
                    )? {
                        if !exec_offer(
                            sb,
                            &mut step_ofrs_to_rm,
                            &mut pending_delete,
                            clob,
                            funds,
                        )? {
                            break;
                        }
                    }
                    if fatal_ter.is_some() {
                        ofrs_to_rm.extend(step_ofrs_to_rm);
                        self.fatal_ter = fatal_ter;
                        return Ok(());
                    }
                }
            }
        } else if self.domain.is_none() {
            let ranked_tip_removed = strands_ranked && !step_ofrs_to_rm.is_empty();
            let lob_q = if ranked_tip_removed {
                raw_tip_quality
            } else {
                None
            };
            let qt = lob_q.and_then(|q| self.quality_threshold_for(q));
            if let Some(amm_ofr) = self.get_amm_offer(sb, qt)? {
                let _ = exec_offer(
                    sb,
                    &mut step_ofrs_to_rm,
                    &mut pending_delete,
                    ActiveOffer::Amm(amm_ofr),
                    None,
                )?;
            }
        }

        if let Some((del_key, del_sle)) = pending_delete.take() {
            let ter = offer_delete(sb, del_key, del_sle)?;
            if !ter.is_tes_success() {
                ofrs_to_rm.extend(step_ofrs_to_rm);
                self.fatal_ter = Some(ter);
                return Ok(());
            }
        }

        ofrs_to_rm.extend(step_ofrs_to_rm);
        self.offers_used = offers_used;
        if offers_used >= K_MAX_OFFERS_PER_STEP {
            self.inactive = true;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn consume_offer(
        &self,
        sb: &mut PaymentSandbox<'_>,
        offer: &mut ActiveOffer,
        consumed_in: STAmount,
        consumed_out: STAmount,
        owner_gives: STAmount,
    ) -> Result<Option<bool>, TxEngineError> {
        let owner = offer.owner();
        let issuer_in = self.book_in.issuer_or_zero();
        let issuer_out = self.book_out.issuer_or_zero();

        if let ActiveOffer::Amm(ref amm) = offer {
            if !amm.check_invariant(&consumed_in, &consumed_out)? {
                return Ok(None);
            }
        }

        let dr = self.send_asset(sb, &issuer_in, &owner, &self.book_in, &consumed_in)?;
        if !dr.is_tes_success() {
            return Ok(None);
        }
        let cr = self.send_asset(sb, &owner, &issuer_out, &self.book_out, &owner_gives)?;
        if !cr.is_tes_success() {
            return Ok(None);
        }

        match offer {
            ActiveOffer::Amm(amm) => {
                amm.amm_ctx.set_amm_used();
                Ok(Some(true))
            }
            ActiveOffer::Clob {
                offer_key,
                offer_sle,
                ..
            } => {
                let cur_in = offer_sle
                    .get_amount(&sf::TAKER_PAYS)
                    .ok_or(TxEngineError::MissingField("TakerPays"))?;
                let cur_out = offer_sle
                    .get_amount(&sf::TAKER_GETS)
                    .ok_or(TxEngineError::MissingField("TakerGets"))?;

                let new_in = cur_in.sub(&consumed_in)?;
                let new_out = cur_out.sub(&consumed_out)?;
                let clamped_in = if new_in.is_negative() {
                    STAmount::zero_for_issue(self.book_in)
                } else {
                    new_in
                };
                let clamped_out = if new_out.is_negative() {
                    STAmount::zero_for_issue(self.book_out)
                } else {
                    new_out
                };

                offer_sle.set_amount(sf::TAKER_PAYS, clamped_in)?;
                offer_sle.set_amount(sf::TAKER_GETS, clamped_out)?;
                sb.update(*offer_key, offer_sle.clone())?;

                Ok(Some(clamped_in.is_zero() || clamped_out.is_zero()))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn limit_step_out(
        offer: &ActiveOffer,
        ofr_in: STAmount,
        ofr_out: STAmount,
        tr_in: u32,
        tr_out: u32,
        limit: STAmount,
        is_mpt_out: bool,
    ) -> Result<(STAmount, STAmount, STAmount, STAmount, STAmount), TxEngineError> {
        let stp_out = limit;
        let owner_gives = multiply_rate(&stp_out, tr_out, is_mpt_out)?;
        let (adj_in, adj_out) = offer.limit_out(&ofr_in, &ofr_out, &stp_out, true)?;
        let stp_in = multiply_rate(&adj_in, tr_in, true)?;
        Ok((adj_in, adj_out, stp_in, stp_out, owner_gives))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn limit_step_in(
        offer: &ActiveOffer,
        ofr_in: STAmount,
        ofr_out: STAmount,
        tr_in: u32,
        tr_out: u32,
        limit: STAmount,
        fix_reduced_v2: bool,
        is_mpt_out: bool,
    ) -> Result<(STAmount, STAmount, STAmount, STAmount, STAmount), TxEngineError> {
        let stp_in = limit;
        let in_lmt = divide_rate(&stp_in, tr_in, false)?;
        let (adj_in, adj_out) = offer.limit_in(&ofr_in, &ofr_out, &in_lmt, fix_reduced_v2)?;
        let stp_out = adj_out;
        let owner_gives = multiply_rate(&adj_out, tr_out, is_mpt_out)?;
        Ok((adj_in, adj_out, stp_in, stp_out, owner_gives))
    }

    pub(super) fn rev(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        af_view: &PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        ofrs_to_rm: &mut Vec<Hash256>,
        out: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        self.cache_in = None;
        self.cache_out = None;
        self.fatal_ter = None;
        let zero_in = STAmount::zero_for_issue(self.book_in);
        let zero_out = STAmount::zero_for_issue(self.book_out);
        let is_mpt_out = matches!(self.book_out, Issue::Mpt { .. });

        let prev_dir = match prev_step {
            Some(p) => p.debt_direction_apply(sb, false)?,
            None => DebtDirection::Issues,
        };
        let prev_direct_src = prev_step.and_then(Step::direct_step_src_acct);
        let prev_is_book = prev_step.is_some_and(Step::is_book);

        let mut remaining_out = out;
        let mut saved_ins = Vec::new();
        let mut saved_outs = Vec::new();
        let mut total_in = zero_in;
        let mut total_out = zero_out;
        let mut failed = false;

        let step_copy = self.clone();
        self.for_each_offer(
            sb,
            af_view,
            prev_dir,
            prev_direct_src,
            prev_is_book,
            ofrs_to_rm,
            |sb,
             offer,
             _tip_q,
             ofr_in,
             ofr_out,
             stp_in,
             stp_out,
             owner_gives,
             ofr_in_rate,
             ofr_out_rate| {
                if remaining_out.is_zero() || remaining_out.is_negative() {
                    return Ok((false, false));
                }
                if stp_out <= remaining_out {
                    let Some(fully) =
                        step_copy.consume_offer(sb, offer, ofr_in, ofr_out, owner_gives)?
                    else {
                        failed = true;
                        return Ok((false, false));
                    };
                    saved_ins.push(stp_in);
                    saved_outs.push(stp_out);
                    total_in = sum_amounts(&saved_ins, zero_in)?;
                    total_out = sum_amounts(&saved_outs, zero_out)?;
                    remaining_out = out.sub(&total_out)?;
                    Ok((true, fully))
                } else {
                    let (adj_in, adj_out, adj_stp_in, _adj_stp_out, adj_owner_gives) =
                        Self::limit_step_out(
                            offer,
                            ofr_in,
                            ofr_out,
                            ofr_in_rate,
                            ofr_out_rate,
                            remaining_out,
                            is_mpt_out,
                        )?;
                    let Some(fully) =
                        step_copy.consume_offer(sb, offer, adj_in, adj_out, adj_owner_gives)?
                    else {
                        failed = true;
                        return Ok((false, false));
                    };
                    saved_ins.push(adj_stp_in);
                    saved_outs.push(remaining_out);
                    total_in = sum_amounts(&saved_ins, zero_in)?;
                    total_out = out;
                    remaining_out = zero_out;
                    Ok((fully, fully))
                }
            },
        )?;

        if failed || remaining_out.is_negative() {
            self.cache_in = Some(zero_in);
            self.cache_out = Some(zero_out);
            return Ok((zero_in, zero_out));
        }
        if remaining_out.is_zero() {
            total_out = out;
        }
        self.cache_in = Some(total_in);
        self.cache_out = Some(total_out);
        Ok((total_in, total_out))
    }

    pub(super) fn fwd(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        af_view: &PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        ofrs_to_rm: &mut Vec<Hash256>,
        in_amt: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        let zero_in = STAmount::zero_for_issue(self.book_in);
        let zero_out = STAmount::zero_for_issue(self.book_out);
        self.fatal_ter = None;
        let is_mpt_out = matches!(self.book_out, Issue::Mpt { .. });
        let cached_in = self.cache_in.unwrap_or(in_amt);
        let cached_out = self.cache_out.unwrap_or(zero_out);

        let prev_dir = match prev_step {
            Some(p) => p.debt_direction_apply(sb, true)?,
            None => DebtDirection::Issues,
        };
        let prev_direct_src = prev_step.and_then(Step::direct_step_src_acct);
        let prev_is_book = prev_step.is_some_and(Step::is_book);
        let fix_reduced_v2 = sb.rules().enabled(&feature_ids::FIX_REDUCED_OFFERS_V2);

        let mut remaining_in = in_amt;
        let mut saved_ins = Vec::new();
        let mut saved_outs = Vec::new();
        let mut total_in = zero_in;
        let mut total_out = zero_out;
        let mut failed = false;

        let step_copy = self.clone();
        self.for_each_offer(
            sb,
            af_view,
            prev_dir,
            prev_direct_src,
            prev_is_book,
            ofrs_to_rm,
            |sb,
             offer,
             _tip_q,
             ofr_in,
             ofr_out,
             stp_in,
             stp_out,
             owner_gives,
             ofr_in_rate,
             ofr_out_rate| {
                if remaining_in.is_zero() || remaining_in.is_negative() {
                    return Ok((false, false));
                }

                let mut process_more = true;
                let (mut adj_in, mut adj_out, mut adj_owner_gives);
                let mut res_adj_in;
                let mut res_adj_out;

                if stp_in <= remaining_in {
                    adj_in = ofr_in;
                    adj_out = ofr_out;
                    adj_owner_gives = owner_gives;
                    saved_ins.push(stp_in);
                    saved_outs.push(stp_out);
                    res_adj_in = sum_amounts(&saved_ins, zero_in)?;
                    res_adj_out = sum_amounts(&saved_outs, zero_out)?;
                } else {
                    let limited = Self::limit_step_in(
                        offer,
                        ofr_in,
                        ofr_out,
                        ofr_in_rate,
                        ofr_out_rate,
                        remaining_in,
                        fix_reduced_v2,
                        is_mpt_out,
                    )?;
                    adj_in = limited.0;
                    adj_out = limited.1;
                    let adj_stp_out = limited.3;
                    adj_owner_gives = limited.4;
                    saved_ins.push(remaining_in);
                    saved_outs.push(adj_stp_out);
                    res_adj_in = in_amt;
                    res_adj_out = sum_amounts(&saved_outs, zero_out)?;
                    process_more = false;
                }

                if step_copy.cache_out.is_some()
                    && res_adj_out > cached_out
                    && res_adj_in <= cached_in
                {
                    let prev_out_sum = sum_amounts(&saved_outs[..saved_outs.len() - 1], zero_out)?;
                    let rem_out = cached_out.sub(&prev_out_sum)?;
                    if !rem_out.is_negative() {
                        let rev_lim = Self::limit_step_out(
                            offer,
                            ofr_in,
                            ofr_out,
                            ofr_in_rate,
                            ofr_out_rate,
                            rem_out,
                            is_mpt_out,
                        )?;
                        if rev_lim.2 == remaining_in {
                            res_adj_in = in_amt;
                            res_adj_out = cached_out;
                            saved_ins.clear();
                            saved_ins.push(res_adj_in);
                            saved_outs.clear();
                            saved_outs.push(res_adj_out);
                            adj_in = rev_lim.0;
                            adj_out = rev_lim.1;
                            adj_owner_gives = rev_lim.4;
                        }
                    }
                }

                let Some(fully) =
                    step_copy.consume_offer(sb, offer, adj_in, adj_out, adj_owner_gives)?
                else {
                    failed = true;
                    return Ok((false, false));
                };
                total_in = res_adj_in;
                total_out = res_adj_out;
                remaining_in = in_amt.sub(&total_in)?;
                Ok((process_more || fully, fully))
            },
        )?;

        if failed || remaining_in.is_negative() {
            self.cache_in = Some(zero_in);
            self.cache_out = Some(zero_out);
            return Ok((zero_in, zero_out));
        }
        if remaining_in.is_zero() {
            total_in = in_amt;
        }
        self.cache_in = Some(total_in);
        self.cache_out = Some(total_out);
        Ok((total_in, total_out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::directory::{book_dir_add, owner_dir_add};
    use crate::fees::FeeSettings;
    use crate::flags::{ApplyFlags, ASF_DEFAULT_RIPPLE, TF_PARTIAL_PAYMENT};
    use crate::helpers::{account_holds, create_account_root};
    use crate::tx::flow::flow;
    use crate::tx::TransactionEngine;
    use crate::view::OpenView;
    use xrpl_codec::{
        STObject, TransactionType, MAX_IOU_EXP, MAX_IOU_MANTISSA, MIN_IOU_EXP, MIN_IOU_MANTISSA,
    };
    use xrpl_crypto::{KeyType, PublicKey, Seed};

    fn kp(byte: u8) -> (PublicKey, AccountId) {
        let (apk, _) = Seed::from_bytes([byte; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let id = apk.account_id();
        (apk.0, id)
    }

    fn kp_u32(idx: u32) -> (PublicKey, AccountId) {
        let mut ent = [0u8; 16];
        ent[0..4].copy_from_slice(&idx.to_be_bytes());
        ent[15] = 0xAA;
        let (apk, _) = Seed::from_bytes(ent)
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let id = apk.account_id();
        (apk.0, id)
    }

    fn add_account(view: &mut OpenView, acct: AccountId, drops: u64, flags: u32, xfer_rate: u32) {
        let mut sle = create_account_root(acct, drops, 1).unwrap();
        sle.set_u32(sf::FLAGS, flags).unwrap();
        if xfer_rate != 0 {
            sle.set_u32(sf::TRANSFER_RATE, xfer_rate).unwrap();
        }
        view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
    }

    fn add_trustline(
        view: &mut OpenView,
        holder: AccountId,
        issuer: AccountId,
        cur: Currency,
        bal_holder: STAmount,
        limit: STAmount,
    ) {
        let (low, high) = if holder < issuer {
            (holder, issuer)
        } else {
            (issuer, holder)
        };
        let raw_bal = if holder < issuer {
            bal_holder
        } else {
            bal_holder.neg()
        };
        let bal_sle = match raw_bal {
            STAmount::Iou {
                value, currency, ..
            } => STAmount::Iou {
                value,
                currency,
                issuer: AccountId::NO_ACCOUNT,
            },
            other => other,
        };
        let zero_lim = STAmount::iou(0, 0, cur, AccountId::NO_ACCOUNT).unwrap();
        let (low_lim, high_lim) = if holder < issuer {
            (limit, zero_lim)
        } else {
            (zero_lim, limit)
        };
        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        sle.set_u32(sf::FLAGS, 0).unwrap();
        sle.set_amount(sf::BALANCE, bal_sle).unwrap();
        sle.set_amount(sf::LOW_LIMIT, low_lim).unwrap();
        sle.set_amount(sf::HIGH_LIMIT, high_lim).unwrap();
        sle.set_u64(sf::LOW_NODE, 0).unwrap();
        sle.set_u64(sf::HIGH_NODE, 0).unwrap();
        view.raw_insert(Keylet::ripple_state(&low, &high, &cur).key, &sle)
            .unwrap();
    }

    fn insert_offer(
        view: &mut OpenView,
        owner: AccountId,
        seq: u32,
        taker_pays: STAmount,
        taker_gets: STAmount,
    ) {
        let offer_k = Keylet::offer(&owner, seq);
        let u_rate = STAmount::get_rate(&taker_gets, &taker_pays);
        let book_base = Keylet::book(&taker_pays.issue(), &taker_gets.issue(), None);
        let book_dir = Keylet::quality(&book_base, u_rate);

        let mut sb = crate::view::Sandbox::new(view, ApplyFlags::NONE);
        let owner_node = owner_dir_add(&mut sb, &owner, offer_k.key)
            .unwrap()
            .unwrap();
        let book_node = book_dir_add(
            &mut sb,
            &book_dir,
            offer_k.key,
            &taker_pays.issue(),
            &taker_gets.issue(),
            u_rate,
            None,
        )
        .unwrap()
        .unwrap();
        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
            .unwrap();
        sle.set_u32(sf::FLAGS, 0).unwrap();
        sle.set_account(sf::ACCOUNT, owner).unwrap();
        sle.set_u32(sf::SEQUENCE, seq).unwrap();
        sle.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
        sle.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
        sle.set_h256(sf::BOOK_DIRECTORY, book_dir.key).unwrap();
        sle.set_u64(sf::BOOK_NODE, book_node).unwrap();
        sle.set_u64(sf::OWNER_NODE, owner_node).unwrap();
        sb.insert(offer_k.key, sle).unwrap();
        let tx_stub = STObject::new();
        sb.into_commit()
            .apply_to_open_view(view, &tx_stub, offer_k.key, TER::TesSuccess, None)
            .unwrap();
    }

    /// HIGH #7: Pre-MPTokensV2, a dust-funded front offer whose fee-clipped output rounds to 0
    /// does not stop the book walk; the payment continues to the next funded offer.
    #[test]
    fn dust_funded_front_offer_with_transfer_fee_does_not_stop_book_walk_pre_v2() {
        let (_, gw) = kp(1);
        let (_, maker_dust) = kp(2);
        let (_, maker_full) = kp(3);
        let (alice_pk, alice) = kp(4);
        let (_, bob) = kp(5);
        let usd = Currency::from_iso("USD").unwrap();

        let mut view = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);
        // Issuer sets 2x TransferRate so dividing MIN_IOU by 2 underflows to 0.
        add_account(
            &mut view,
            gw,
            100_000_000,
            ASF_DEFAULT_RIPPLE,
            2_000_000_000,
        );
        add_account(&mut view, maker_dust, 1_000_000_000, 0, 0);
        add_account(&mut view, maker_full, 1_000_000_000, 0, 0);
        add_account(&mut view, alice, 1_000_000_000, 0, 0);
        add_account(&mut view, bob, 1_000_000_000, 0, 0);

        let lim = STAmount::iou(1_000, 0, usd, AccountId::NO_ACCOUNT).unwrap();
        let dust_usd = STAmount::iou_from_u64(
            MIN_IOU_MANTISSA,
            i32::from(MIN_IOU_EXP),
            false,
            usd,
            AccountId::NO_ACCOUNT,
        )
        .unwrap();
        add_trustline(&mut view, maker_dust, gw, usd, dust_usd, lim);
        add_trustline(
            &mut view,
            maker_full,
            gw,
            usd,
            STAmount::iou(100, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
            lim,
        );
        add_trustline(
            &mut view,
            bob,
            gw,
            usd,
            STAmount::iou(0, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
            lim,
        );

        // Front offer (dust-funded) and second offer (fully funded) at the same quality.
        let pays = STAmount::xrp(10_000_000).unwrap();
        let gets = STAmount::iou(10, 0, usd, gw).unwrap();
        insert_offer(&mut view, maker_dust, 1, pays, gets);
        insert_offer(&mut view, maker_full, 1, pays, gets);

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, alice).unwrap();
        tx.set_account(sf::DESTINATION, bob).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::iou(5, 0, usd, gw).unwrap())
            .unwrap();
        tx.set_amount(sf::SEND_MAX, STAmount::xrp(50_000_000).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, alice_pk.as_bytes().to_vec())
            .unwrap();

        let res = TransactionEngine::new()
            .apply(&mut view, &tx, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);

        let bob_usd = account_holds(
            &crate::view::Sandbox::new(&view, ApplyFlags::NONE),
            &bob,
            &usd,
            &gw,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap();
        assert_eq!(bob_usd, STAmount::iou(5, 0, usd, gw).unwrap());
    }

    /// HIGH #8: 505 partially funded offers are each counted once (not twice) toward
    /// `K_MAX_OFFERS_PER_STEP` (1000), so all 505 are consumed in a single payment.
    #[test]
    fn partially_funded_offers_counted_once_toward_step_limit() {
        let (_, gw) = kp(10);
        let (alice_pk, alice) = kp(11);
        let (_, bob) = kp(12);
        let usd = Currency::from_iso("USD").unwrap();

        let mut view = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);
        add_account(&mut view, gw, 100_000_000, ASF_DEFAULT_RIPPLE, 0);
        add_account(&mut view, alice, 10_000_000_000, 0, 0);
        add_account(&mut view, bob, 100_000_000, 0, 0);

        let big_lim = STAmount::iou(100_000, 0, usd, AccountId::NO_ACCOUNT).unwrap();
        add_trustline(
            &mut view,
            bob,
            gw,
            usd,
            STAmount::iou(0, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
            big_lim,
        );

        let n_offers: u32 = 505;
        let pays = STAmount::xrp(10_000_000).unwrap();
        let gets = STAmount::iou(10, 0, usd, gw).unwrap();
        let half_usd = STAmount::iou(5, 0, usd, AccountId::NO_ACCOUNT).unwrap();

        for i in 1..=n_offers {
            let (_, maker) = kp_u32(i);
            add_account(&mut view, maker, 100_000_000, 0, 0);
            add_trustline(&mut view, maker, gw, usd, half_usd, big_lim);
            insert_offer(&mut view, maker, 1, pays, gets);
        }

        let target_usd = STAmount::iou(i128::from(n_offers) * 5, 0, usd, gw).unwrap();
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, alice).unwrap();
        tx.set_account(sf::DESTINATION, bob).unwrap();
        tx.set_amount(sf::AMOUNT, target_usd).unwrap();
        tx.set_amount(sf::SEND_MAX, STAmount::xrp(5_000_000_000).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_u32(sf::FLAGS, TF_PARTIAL_PAYMENT).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, alice_pk.as_bytes().to_vec())
            .unwrap();

        let res = TransactionEngine::new()
            .apply(&mut view, &tx, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);

        let bob_usd = account_holds(
            &crate::view::Sandbox::new(&view, ApplyFlags::NONE),
            &bob,
            &usd,
            &gw,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap();
        assert_eq!(bob_usd, target_usd);
    }

    /// HIGH #9: When an AMM pool hits arithmetic overflow in `get_offer`, `flow()` skips the
    /// pool (`Ok(None)`) and still fills the CLOB instead of aborting with `TefException`.
    #[test]
    fn amm_overflow_skips_pool_instead_of_aborting() {
        let (_, gw) = kp(20);
        let (_, amm_acct) = kp(21);
        let (_, maker) = kp(22);
        let (_, alice) = kp(23);
        let (_, bob) = kp(24);
        let usd = Currency::from_iso("USD").unwrap();
        let eur = Currency::from_iso("EUR").unwrap();

        let rules = Rules::from_ids([feature_ids::AMM]);
        let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
        add_account(&mut view, gw, 100_000_000, ASF_DEFAULT_RIPPLE, 0);
        add_account(&mut view, amm_acct, 100_000_000, 0, 0);
        add_account(&mut view, maker, 100_000_000, 0, 0);
        add_account(&mut view, alice, 100_000_000, 0, 0);
        add_account(&mut view, bob, 100_000_000, 0, 0);

        let max_usd = STAmount::iou_from_u64(
            MAX_IOU_MANTISSA,
            i32::from(MAX_IOU_EXP),
            false,
            usd,
            AccountId::NO_ACCOUNT,
        )
        .unwrap();
        let max_eur = STAmount::iou_from_u64(
            MAX_IOU_MANTISSA,
            i32::from(MAX_IOU_EXP),
            false,
            eur,
            AccountId::NO_ACCOUNT,
        )
        .unwrap();
        let lim_usd = max_usd;
        let lim_eur = max_eur;

        // AMM pool holds max-exponent USD and EUR so `max_offer` / `swap_asset_out` overflows.
        add_trustline(&mut view, amm_acct, gw, usd, max_usd, lim_usd);
        add_trustline(&mut view, amm_acct, gw, eur, max_eur, lim_eur);

        let usd_issue = Issue::Iou {
            currency: usd,
            issuer: gw,
        };
        let eur_issue = Issue::Iou {
            currency: eur,
            issuer: gw,
        };
        let amm_k = Keylet::amm(&usd_issue, &eur_issue);
        let mut amm_sle = STObject::new();
        amm_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Amm.as_u16())
            .unwrap();
        amm_sle.set_account(sf::ACCOUNT, amm_acct).unwrap();
        amm_sle.set_u16(sf::TRADING_FEE, 500).unwrap();
        amm_sle.set_issue(sf::ASSET, usd_issue).unwrap();
        amm_sle.set_issue(sf::ASSET2, eur_issue).unwrap();
        amm_sle
            .set_amount(
                sf::LP_TOKEN_BALANCE,
                STAmount::iou(1_000, 0, usd, amm_acct).unwrap(),
            )
            .unwrap();
        view.raw_insert(amm_k.key, &amm_sle).unwrap();

        // Alice holds 100 USD, maker offers 10 EUR for 10 USD, Bob trusts EUR.
        add_trustline(
            &mut view,
            alice,
            gw,
            usd,
            STAmount::iou(100, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
            lim_usd,
        );
        add_trustline(
            &mut view,
            maker,
            gw,
            usd,
            STAmount::iou(0, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
            lim_usd,
        );
        add_trustline(
            &mut view,
            maker,
            gw,
            eur,
            STAmount::iou(100, 0, eur, AccountId::NO_ACCOUNT).unwrap(),
            lim_eur,
        );
        add_trustline(
            &mut view,
            bob,
            gw,
            eur,
            STAmount::iou(0, 0, eur, AccountId::NO_ACCOUNT).unwrap(),
            lim_eur,
        );
        insert_offer(
            &mut view,
            maker,
            1,
            STAmount::iou(10, 0, usd, gw).unwrap(),
            STAmount::iou(10, 0, eur, gw).unwrap(),
        );

        let mut sb = crate::view::Sandbox::new(&view, ApplyFlags::NONE);
        let mut psb = PaymentSandbox::new(&sb);
        let rc = flow(
            &mut psb,
            STAmount::iou(10, 0, eur, gw).unwrap(),
            alice,
            bob,
            None,
            true,
            false,
            false,
            OfferCrossing::No,
            None,
            Some(STAmount::iou(20, 0, usd, gw).unwrap()),
            None,
        )
        .unwrap();
        assert_eq!(rc.ter, TER::TesSuccess);
        assert_eq!(rc.actual_out, STAmount::iou(10, 0, eur, gw).unwrap());
        psb.into_commit().apply_to_parent(&mut sb).unwrap();
    }
}
