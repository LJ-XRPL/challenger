//! IOU trustline step (`DirectStep.cpp`).

use xrpl_codec::{sf, Currency, Issue, STAmount};
use xrpl_crypto::AccountId;

use crate::error::TxEngineError;
use crate::helpers::{
    account_holds, credit_balance, credit_limit, ripple_credit, transfer_rate, FreezeHandling,
    SpendableHandling, QUALITY_ONE,
};
use crate::keylet::Keylet;
use crate::view::{ApplyView, PaymentSandbox, ReadView};

use super::{divide_rate, multiply_rate, with_issue, DebtDirection, Quality, Step};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DirectStepCache {
    pub(super) in_amt: STAmount,
    src_to_dst: STAmount,
    pub(super) out_amt: STAmount,
    src_debt_dir: DebtDirection,
}

#[derive(Debug, Clone)]
pub(super) struct DirectStep {
    pub(super) src: AccountId,
    pub(super) dst: AccountId,
    pub(super) currency: Currency,
    pub(super) is_last: bool,
    pub(super) offer_crossing: bool,
    pub(super) cache: Option<DirectStepCache>,
}

impl PartialEq for DirectStep {
    fn eq(&self, other: &Self) -> bool {
        self.src == other.src
            && self.dst == other.dst
            && self.currency == other.currency
            && self.is_last == other.is_last
            && self.offer_crossing == other.offer_crossing
    }
}

impl DirectStep {
    fn max_payment_flow(
        &self,
        sb: &dyn ApplyView,
    ) -> Result<(STAmount, DebtDirection), TxEngineError> {
        let src_owed = account_holds(
            sb,
            &self.src,
            &self.currency,
            &self.dst,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )?;
        if !src_owed.is_zero() && !src_owed.is_negative() {
            return Ok((src_owed, DebtDirection::Redeems));
        }
        let limit = credit_limit(sb, &self.dst, &self.src, &self.currency)?;
        let avail = limit.add(&src_owed)?;
        Ok((
            with_issue(avail, Issue::iou(self.currency, self.src)?),
            DebtDirection::Issues,
        ))
    }

    fn max_flow(
        &self,
        sb: &dyn ApplyView,
        desired: &STAmount,
    ) -> Result<(STAmount, DebtDirection), TxEngineError> {
        if self.offer_crossing && self.is_last {
            return Ok((*desired, DebtDirection::Issues));
        }
        self.max_payment_flow(sb)
    }

    fn debt_direction_read(
        &self,
        sb: &dyn ReadView,
        forward: bool,
    ) -> Result<DebtDirection, TxEngineError> {
        if forward {
            if let Some(c) = &self.cache {
                return Ok(c.src_debt_dir);
            }
        }
        // In ReadView without PaymentSandbox adjustments, balance is read directly.
        // Callers inside rev/fwd use `debt_direction_apply`.
        // `credit_balance(sb, dst, src, currency)` returns how much `dst` owes `src`,
        // matching `rippled` `DirectStepI::debtDirection` (`accountHolds(src, dst)`).
        let bal = credit_balance(sb, &self.dst, &self.src, &self.currency)?;
        if !bal.is_zero() && !bal.is_negative() {
            Ok(DebtDirection::Redeems)
        } else {
            Ok(DebtDirection::Issues)
        }
    }

    pub(super) fn debt_direction_apply(
        &self,
        sb: &dyn ApplyView,
        forward: bool,
    ) -> Result<DebtDirection, TxEngineError> {
        if forward {
            if let Some(c) = &self.cache {
                return Ok(c.src_debt_dir);
            }
        }
        let src_owed = account_holds(
            sb,
            &self.src,
            &self.currency,
            &self.dst,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )?;
        if !src_owed.is_zero() && !src_owed.is_negative() {
            Ok(DebtDirection::Redeems)
        } else {
            Ok(DebtDirection::Issues)
        }
    }

    pub(super) fn quality_in(&self, sb: &dyn ReadView) -> Result<u32, TxEngineError> {
        if self.offer_crossing || self.src == self.dst {
            return Ok(QUALITY_ONE);
        }
        let Some(sle) = sb.read(&Keylet::ripple_state(&self.dst, &self.src, &self.currency))?
        else {
            return Ok(QUALITY_ONE);
        };
        let field = if self.dst < self.src {
            &sf::LOW_QUALITY_IN
        } else {
            &sf::HIGH_QUALITY_IN
        };
        let q = sle.get_u32(field).unwrap_or(0);
        Ok(if q == 0 { QUALITY_ONE } else { q })
    }

    fn quality_out(&self, sb: &dyn ReadView) -> Result<u32, TxEngineError> {
        if self.offer_crossing || self.src == self.dst {
            return Ok(QUALITY_ONE);
        }
        let Some(sle) = sb.read(&Keylet::ripple_state(&self.dst, &self.src, &self.currency))?
        else {
            return Ok(QUALITY_ONE);
        };
        let field = if self.src < self.dst {
            &sf::LOW_QUALITY_OUT
        } else {
            &sf::HIGH_QUALITY_OUT
        };
        let q = sle.get_u32(field).unwrap_or(0);
        Ok(if q == 0 { QUALITY_ONE } else { q })
    }

    fn qualities_src_redeems(
        &self,
        sb: &dyn ReadView,
        prev_step: Option<&Step>,
    ) -> Result<(u32, u32), TxEngineError> {
        let Some(prev) = prev_step else {
            return Ok((QUALITY_ONE, QUALITY_ONE));
        };
        let prev_qin = prev.line_quality_in(sb)?;
        let src_q_out = self.quality_out(sb)?;
        Ok((prev_qin.max(src_q_out), QUALITY_ONE))
    }

    fn qualities_src_issues(
        &self,
        sb: &dyn ReadView,
        prev_dir: DebtDirection,
    ) -> Result<(u32, u32), TxEngineError> {
        let src_q_out = if prev_dir == DebtDirection::Redeems {
            transfer_rate(sb, &self.src)?
        } else {
            QUALITY_ONE
        };
        let mut dst_q_in = self.quality_in(sb)?;
        if self.is_last && dst_q_in > QUALITY_ONE {
            dst_q_in = QUALITY_ONE;
        }
        Ok((src_q_out, dst_q_in))
    }

    pub(super) fn quality_upper_bound(
        &self,
        v: &dyn ReadView,
        prev_dir: DebtDirection,
        prev_step: Option<&Step>,
    ) -> Result<(Option<Quality>, DebtDirection), TxEngineError> {
        let dir = self.debt_direction_read(v, true)?;
        let (src_q_out, dst_q_in) = if dir == DebtDirection::Redeems {
            self.qualities_src_redeems(v, prev_step)?
        } else {
            self.qualities_src_issues(v, prev_dir)?
        };
        let out_amt =
            STAmount::iou_from_u64(u64::from(dst_q_in), 0, false, self.currency, self.src)?;
        let in_amt =
            STAmount::iou_from_u64(u64::from(src_q_out), 0, false, self.currency, self.src)?;
        Ok((Some(Quality::from_amounts(&out_amt, &in_amt)), dir))
    }

    pub(super) fn rev(
        &mut self,
        sb: &mut PaymentSandbox<'_>,
        prev_step: Option<&Step>,
        out: STAmount,
    ) -> Result<(STAmount, STAmount), TxEngineError> {
        self.cache = None;
        let zero = STAmount::zero_iou(self.currency, self.src)?;
        let (max_src_to_dst, src_debt_dir) = self.max_flow(sb, &out)?;
        let (src_q_out, dst_q_in) = if src_debt_dir == DebtDirection::Redeems {
            self.qualities_src_redeems(sb, prev_step)?
        } else {
            let prev_dir = match prev_step {
                Some(p) => p.debt_direction_apply(sb, false)?,
                None => DebtDirection::Issues,
            };
            self.qualities_src_issues(sb, prev_dir)?
        };

        if max_src_to_dst.is_zero() || max_src_to_dst.is_negative() {
            self.cache = Some(DirectStepCache {
                in_amt: zero,
                src_to_dst: zero,
                out_amt: zero,
                src_debt_dir,
            });
            return Ok((zero, zero));
        }

        let iss = Issue::iou(
            self.currency,
            if src_debt_dir == DebtDirection::Redeems {
                self.dst
            } else {
                self.src
            },
        )?;
        let src_to_dst = divide_rate(&out, dst_q_in, true)?;

        if src_to_dst <= max_src_to_dst {
            let in_amt = multiply_rate(&src_to_dst, src_q_out, true)?;
            self.cache = Some(DirectStepCache {
                in_amt,
                src_to_dst,
                out_amt: out,
                src_debt_dir,
            });
            let send_amt = with_issue(src_to_dst, iss);
            let ter = ripple_credit(sb, &self.src, &self.dst, &send_amt)?;
            if !ter.is_tes_success() {
                self.cache = Some(DirectStepCache {
                    in_amt: zero,
                    src_to_dst: zero,
                    out_amt: zero,
                    src_debt_dir,
                });
                return Ok((zero, zero));
            }
            Ok((in_amt, out))
        } else {
            let in_amt = multiply_rate(&max_src_to_dst, src_q_out, true)?;
            let actual_out = multiply_rate(&max_src_to_dst, dst_q_in, false)?;
            self.cache = Some(DirectStepCache {
                in_amt,
                src_to_dst: max_src_to_dst,
                out_amt: actual_out,
                src_debt_dir,
            });
            let send_amt = with_issue(max_src_to_dst, iss);
            let ter = ripple_credit(sb, &self.src, &self.dst, &send_amt)?;
            if !ter.is_tes_success() {
                self.cache = Some(DirectStepCache {
                    in_amt: zero,
                    src_to_dst: zero,
                    out_amt: zero,
                    src_debt_dir,
                });
                return Ok((zero, zero));
            }
            Ok((in_amt, actual_out))
        }
    }

    fn set_cache_limiting(
        &mut self,
        fwd_in: STAmount,
        fwd_src_to_dst: STAmount,
        fwd_out: STAmount,
        src_debt_dir: DebtDirection,
    ) {
        let Some(ref mut c) = self.cache else {
            self.cache = Some(DirectStepCache {
                in_amt: fwd_in,
                src_to_dst: fwd_src_to_dst,
                out_amt: fwd_out,
                src_debt_dir,
            });
            return;
        };
        if c.in_amt < fwd_in {
            if let Ok(small_diff) = STAmount::iou_from_u64(1, -9, false, self.currency, self.src) {
                if let Ok(diff) = fwd_in.sub(&c.in_amt) {
                    if diff > small_diff {
                        let ratio_over = c.in_amt.mantissa() == 0
                            || fwd_in.exponent() != c.in_amt.exponent()
                            || u128::from(fwd_in.mantissa()) * 100
                                > u128::from(c.in_amt.mantissa()) * 101;
                        if ratio_over {
                            *c = DirectStepCache {
                                in_amt: fwd_in,
                                src_to_dst: fwd_src_to_dst,
                                out_amt: fwd_out,
                                src_debt_dir,
                            };
                            return;
                        }
                    }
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
        let cached_src_to_dst = self.cache.as_ref().map_or(in_amt, |c| c.src_to_dst);
        let zero = STAmount::zero_iou(self.currency, self.src)?;
        let (max_src_to_dst, src_debt_dir) = self.max_flow(sb, &cached_src_to_dst)?;
        let (src_q_out, dst_q_in) = if src_debt_dir == DebtDirection::Redeems {
            self.qualities_src_redeems(sb, prev_step)?
        } else {
            let prev_dir = match prev_step {
                Some(p) => p.debt_direction_apply(sb, true)?,
                None => DebtDirection::Issues,
            };
            self.qualities_src_issues(sb, prev_dir)?
        };

        if max_src_to_dst.is_zero() || max_src_to_dst.is_negative() {
            self.cache = Some(DirectStepCache {
                in_amt: zero,
                src_to_dst: zero,
                out_amt: zero,
                src_debt_dir,
            });
            return Ok((zero, zero));
        }

        let iss = Issue::iou(
            self.currency,
            if src_debt_dir == DebtDirection::Redeems {
                self.dst
            } else {
                self.src
            },
        )?;
        let src_to_dst = divide_rate(&in_amt, src_q_out, false)?;

        if src_to_dst <= max_src_to_dst {
            let out_amt = multiply_rate(&src_to_dst, dst_q_in, false)?;
            self.set_cache_limiting(in_amt, src_to_dst, out_amt, src_debt_dir);
        } else {
            let actual_in = multiply_rate(&max_src_to_dst, src_q_out, true)?;
            let out_amt = multiply_rate(&max_src_to_dst, dst_q_in, false)?;
            self.set_cache_limiting(actual_in, max_src_to_dst, out_amt, src_debt_dir);
        }

        let c = self.cache.as_ref().expect("cache set above").clone();
        let send_amt = with_issue(c.src_to_dst, iss);
        let ter = ripple_credit(sb, &self.src, &self.dst, &send_amt)?;
        if !ter.is_tes_success() {
            self.cache = Some(DirectStepCache {
                in_amt: zero,
                src_to_dst: zero,
                out_amt: zero,
                src_debt_dir,
            });
            return Ok((zero, zero));
        }
        Ok((c.in_amt, c.out_amt))
    }
}
