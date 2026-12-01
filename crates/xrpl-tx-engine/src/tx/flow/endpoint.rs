//! XRP and MPT endpoint steps (`XRPEndpointStep.cpp`, `MPTEndpointStep.cpp`).

use xrpl_codec::{sf, Issue, STAmount, K_MAX_MP_TOKEN_AMOUNT};
use xrpl_crypto::AccountId;

use crate::error::TxEngineError;
use crate::helpers::{
    account_holds_mpt, mpt_send_with_opts, mpt_transfer_rate, xrp_liquid_apply, FreezeHandling,
    SpendableHandling, QUALITY_ONE,
};
use crate::keylet::Keylet;
use crate::view::{ApplyView, PaymentSandbox, ReadView};

use super::{DebtDirection, Quality, Step};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct XrpEndpointStep {
    pub(super) acc: AccountId,
    pub(super) is_last: bool,
    pub(super) reserve_reduction: i32,
    pub(super) cache: Option<u64>,
}

impl XrpEndpointStep {
    pub(super) fn apply_xrp(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        req_drops: u64,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        let bal = xrp_liquid_apply(sb, &self.acc, self.reserve_reduction)?;
        let res = if self.is_last {
            req_drops
        } else {
            bal.min(req_drops)
        };
        if res == 0 {
            self.cache = Some(0);
            return Ok((STAmount::zero_xrp(), STAmount::zero_xrp()));
        }
        let acct_keylet = Keylet::account(&self.acc);
        let Some(mut sle) = sb.peek(&acct_keylet)? else {
            return Ok((STAmount::zero_xrp(), STAmount::zero_xrp()));
        };
        let cur = match sle.get_amount(&sf::BALANCE) {
            Some(STAmount::Xrp { drops, negative }) if !negative => drops,
            _ => return Err(TxEngineError::MissingField("Balance")),
        };
        let cur_amt = STAmount::xrp(cur)?;
        let amt = STAmount::xrp(res)?;
        let next = if self.is_last {
            let n = cur
                .checked_add(res)
                .ok_or_else(|| TxEngineError::CorruptLedgerState("XRP balance overflow".into()))?;
            sb.credit_hook_iou(&AccountId::ZERO, &self.acc, &amt, &cur_amt.neg());
            n
        } else {
            if cur < res {
                return Ok((STAmount::zero_xrp(), STAmount::zero_xrp()));
            }
            sb.credit_hook_iou(&self.acc, &AccountId::ZERO, &amt, &cur_amt);
            cur - res
        };
        sle.set_amount(sf::BALANCE, STAmount::xrp(next)?)?;
        sb.update(acct_keylet.key, sle)?;
        self.cache = Some(res);
        Ok((amt, amt))
    }
}

fn mul_ratio_mpt(val: u64, num: u32, den: u32, round_up: bool) -> Result<u64, TxEngineError> {
    if den == 0 {
        return Err(TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow));
    }
    let prod = u128::from(val) * u128::from(num);
    let d = u128::from(den);
    let q = prod / d;
    let r = prod % d;
    let res = if round_up && r != 0 { q + 1 } else { q };
    u64::try_from(res).map_err(|_| TxEngineError::Codec(xrpl_codec::CodecError::AmountOverflow))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MptEndpointCache {
    pub(super) in_amt: STAmount,
    src_to_dst: STAmount,
    pub(super) out_amt: STAmount,
    src_debt_dir: DebtDirection,
}

#[derive(Debug, Clone)]
pub(super) struct MptEndpointStep {
    pub(super) src: AccountId,
    pub(super) dst: AccountId,
    pub(super) mpt_id: [u8; 24],
    pub(super) is_last: bool,
    pub(super) offer_crossing: bool,
    pub(super) has_prev_step: bool,
    pub(super) cache: Option<MptEndpointCache>,
}

impl PartialEq for MptEndpointStep {
    fn eq(&self, other: &Self) -> bool {
        self.src == other.src && self.dst == other.dst && self.mpt_id == other.mpt_id
    }
}

impl MptEndpointStep {
    fn issuer(&self) -> AccountId {
        AccountId::from_slice(&self.mpt_id[4..24]).unwrap_or(AccountId::ZERO)
    }

    fn issue(&self) -> Issue {
        Issue::Mpt {
            mpt_id: self.mpt_id,
        }
    }

    fn reset_cache(&mut self, dir: DebtDirection) {
        let z = STAmount::zero_for_issue(self.issue());
        self.cache = Some(MptEndpointCache {
            in_amt: z,
            src_to_dst: z,
            out_amt: z,
            src_debt_dir: dir,
        });
    }

    fn max_payment_flow(
        &self,
        sb: &dyn ReadView,
    ) -> Result<(STAmount, DebtDirection), TxEngineError> {
        let max_flow = account_holds_mpt(
            sb,
            &self.src,
            &self.mpt_id,
            FreezeHandling::IgnoreFreeze,
            false,
            SpendableHandling::FullBalance,
        )?;
        let issuer = self.issuer();
        if self.src != issuer {
            return Ok((max_flow, DebtDirection::Redeems));
        }
        if !self.has_prev_step {
            return Ok((max_flow, DebtDirection::Issues));
        }
        if let Some(sle) = sb.read(&Keylet::mptoken_issuance(&self.mpt_id))? {
            let max_amt = sle
                .get_u64(&sf::MAXIMUM_AMOUNT)
                .unwrap_or(K_MAX_MP_TOKEN_AMOUNT);
            return Ok((
                STAmount::mpt(max_amt, false, self.mpt_id)?,
                DebtDirection::Issues,
            ));
        }
        Ok((
            STAmount::zero_for_issue(self.issue()),
            DebtDirection::Issues,
        ))
    }

    pub(super) fn debt_direction_apply(&self, forward: bool) -> DebtDirection {
        if forward {
            if let Some(ref c) = self.cache {
                return c.src_debt_dir;
            }
        }
        if self.src == self.issuer() {
            DebtDirection::Issues
        } else {
            DebtDirection::Redeems
        }
    }

    fn qualities_src_redeems(
        &self,
        sb: &dyn ReadView,
        prev_step: Option<&Step>,
    ) -> Result<(u32, u32), TxEngineError> {
        let prev_q_in = match prev_step {
            Some(p) => p.line_quality_in(sb)?,
            None => return Ok((QUALITY_ONE, QUALITY_ONE)),
        };
        Ok((prev_q_in.max(QUALITY_ONE), QUALITY_ONE))
    }

    fn qualities_src_issues(
        &self,
        sb: &dyn ReadView,
        prev_dir: DebtDirection,
    ) -> Result<(u32, u32), TxEngineError> {
        let src_q_out = if prev_dir == DebtDirection::Redeems {
            u32::try_from(mpt_transfer_rate(sb, &self.mpt_id)?).unwrap_or(u32::MAX)
        } else {
            QUALITY_ONE
        };
        Ok((src_q_out, QUALITY_ONE))
    }

    pub(super) fn quality_upper_bound(
        &self,
        v: &dyn ReadView,
        prev_dir: DebtDirection,
        prev_step: Option<&Step>,
    ) -> Result<(Option<Quality>, DebtDirection), TxEngineError> {
        let dir = self.debt_direction_apply(false);
        let (src_q_out, _dst_q_in) = if dir == DebtDirection::Redeems {
            self.qualities_src_redeems(v, prev_step)?
        } else {
            self.qualities_src_issues(v, prev_dir)?
        };
        let one = STAmount::mpt(u64::from(QUALITY_ONE), false, self.mpt_id)?;
        let out = STAmount::mpt(u64::from(src_q_out), false, self.mpt_id)?;
        Ok((Some(Quality::from_amounts(&one, &out)), dir))
    }

    pub(super) fn rev(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        out: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        self.cache = None;
        let zero = STAmount::zero_for_issue(self.issue());
        let (max_src_to_dst, src_debt_dir) = self.max_payment_flow(sb)?;
        let (src_q_out, _dst_q_in) = if src_debt_dir == DebtDirection::Redeems {
            self.qualities_src_redeems(sb, prev_step)?
        } else {
            let prev_dir = match prev_step {
                Some(p) => p.debt_direction_apply(sb, false)?,
                None => DebtDirection::Issues,
            };
            self.qualities_src_issues(sb, prev_dir)?
        };

        if max_src_to_dst.is_zero() || max_src_to_dst.is_negative() {
            self.reset_cache(src_debt_dir);
            return Ok((zero, zero));
        }

        let max_repr = mul_ratio_mpt(K_MAX_MP_TOKEN_AMOUNT, QUALITY_ONE, src_q_out, false)?;
        let src_to_dst_val = out.mantissa().min(max_src_to_dst.mantissa()).min(max_repr);
        let in_val = mul_ratio_mpt(src_to_dst_val, src_q_out, QUALITY_ONE, true)?;

        let src_to_dst = STAmount::mpt(src_to_dst_val, false, self.mpt_id)?;
        let in_amt = STAmount::mpt(in_val, false, self.mpt_id)?;

        self.cache = Some(MptEndpointCache {
            in_amt,
            src_to_dst,
            out_amt: src_to_dst,
            src_debt_dir,
        });

        let ter = mpt_send_with_opts(
            sb,
            &self.src,
            &self.dst,
            &self.mpt_id,
            src_to_dst_val,
            self.has_prev_step,
            self.offer_crossing && self.is_last,
        )?;
        if !ter.is_tes_success() {
            self.reset_cache(src_debt_dir);
            return Ok((zero, zero));
        }
        Ok((in_amt, src_to_dst))
    }

    fn set_cache_limiting(
        &mut self,
        fwd_in: STAmount,
        fwd_src_to_dst: STAmount,
        fwd_out: STAmount,
        src_debt_dir: DebtDirection,
    ) {
        let Some(ref mut c) = self.cache else {
            self.cache = Some(MptEndpointCache {
                in_amt: fwd_in,
                src_to_dst: fwd_src_to_dst,
                out_amt: fwd_out,
                src_debt_dir,
            });
            return;
        };
        if c.in_amt < fwd_in {
            let diff = fwd_in.mantissa().saturating_sub(c.in_amt.mantissa());
            if diff > 1 {
                let ratio_over = c.in_amt.mantissa() == 0
                    || u128::from(fwd_in.mantissa()) * 100 > u128::from(c.in_amt.mantissa()) * 101;
                if ratio_over {
                    *c = MptEndpointCache {
                        in_amt: fwd_in,
                        src_to_dst: fwd_src_to_dst,
                        out_amt: fwd_out,
                        src_debt_dir,
                    };
                    return;
                }
            }
        }
        c.in_amt = fwd_in;
        if fwd_src_to_dst < c.src_to_dst {
            c.src_to_dst = fwd_src_to_dst;
        }
        if fwd_out < c.out_amt {
            c.out_amt = fwd_out;
        }
        c.src_debt_dir = src_debt_dir;
    }

    pub(super) fn fwd(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        in_amt: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        let zero = STAmount::zero_for_issue(self.issue());
        let (max_src_to_dst, src_debt_dir) = self.max_payment_flow(sb)?;
        let (src_q_out, _dst_q_in) = if src_debt_dir == DebtDirection::Redeems {
            self.qualities_src_redeems(sb, prev_step)?
        } else {
            let prev_dir = match prev_step {
                Some(p) => p.debt_direction_apply(sb, true)?,
                None => DebtDirection::Issues,
            };
            self.qualities_src_issues(sb, prev_dir)?
        };

        if max_src_to_dst.is_zero() || max_src_to_dst.is_negative() {
            self.reset_cache(src_debt_dir);
            return Ok((zero, zero));
        }

        let src_to_dst_val = mul_ratio_mpt(in_amt.mantissa(), QUALITY_ONE, src_q_out, false)?;
        let src_to_dst = STAmount::mpt(src_to_dst_val, false, self.mpt_id)?;
        if src_to_dst <= max_src_to_dst {
            self.set_cache_limiting(in_amt, src_to_dst, src_to_dst, src_debt_dir);
        } else {
            let Ok(actual_in_val) =
                mul_ratio_mpt(max_src_to_dst.mantissa(), src_q_out, QUALITY_ONE, true)
            else {
                self.reset_cache(src_debt_dir);
                return Ok((zero, zero));
            };
            let actual_in = STAmount::mpt(actual_in_val, false, self.mpt_id)?;
            self.set_cache_limiting(actual_in, max_src_to_dst, max_src_to_dst, src_debt_dir);
        }

        let c = self
            .cache
            .clone()
            .ok_or(TxEngineError::InvalidViewOperation(
                "flow step cache not populated",
            ))?;
        let ter = mpt_send_with_opts(
            sb,
            &self.src,
            &self.dst,
            &self.mpt_id,
            c.src_to_dst.mantissa(),
            self.has_prev_step,
            self.offer_crossing && self.is_last,
        )?;
        if !ter.is_tes_success() {
            self.reset_cache(src_debt_dir);
            return Ok((zero, zero));
        }
        Ok((c.in_amt, c.out_amt))
    }
}
