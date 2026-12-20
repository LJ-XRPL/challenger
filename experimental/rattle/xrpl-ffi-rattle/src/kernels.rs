//! The kernels that `lib.rt` exports to C.
//!
//! Plain `no_std` Rust with no allocation, no `unsafe` and no dependency. It is compiled twice
//! from the same text: by Rattle, which proves each function against its clause in `FfiSpec`
//! (`lib.rt`) and compiles it at O3 into the native library, and by `rustc`, for every target
//! that the native library doesn't cover (`../rust-bridge`).
//!
//! Each body follows the crate that first proved it: `xrpl-codec-rattle` (VL prefixes),
//! `xrpl-consensus-rattle` (close times), `xrpl-txengine-rattle` (AMM swap),
//! `xrpl-orderbook-rattle` (crossing) and `xrpl-vault-rattle` (deposit pricing).

use crate::FfiSpec;

/// Maximum byte length representable by a 3-byte XRPL VL prefix.
pub const MAX_VL_LEN: usize = 918_744;

/// One whole, in trading-fee units.
pub const FEE_UNITS: u32 = 100_000;

/// The largest trading fee, 1% (`TRADING_FEE_THRESHOLD`).
pub const MAX_FEE: u32 = 1_000;

/// 2^64 - 1.
pub const U64_MAX: u64 = 18_446_744_073_709_551_615;

/// Why a VL prefix was refused. Mirrors the VL variants of `xrpl_codec::CodecError`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VlError {
    /// The input ends inside the prefix.
    UnexpectedEof,
    /// A 3-byte prefix that stands for more than `MAX_VL_LEN` bytes.
    VlLengthTooLarge,
    /// The first byte is `0xFF`, which starts no prefix.
    InvalidVlLength,
}

/// The verified kernels. Its functions are `FfiSpec`'s.
pub struct Kernels;

impl FfiSpec for Kernels {
    fn encode_vl(len: usize, out: &mut [u8; 3]) -> usize {
        if len <= 192 {
            out[0] = len as u8;
            1
        } else if len <= 12_480 {
            let adjusted = len - 193;
            out[0] = 193 + (adjusted >> 8) as u8;
            out[1] = (adjusted & 0xFF) as u8;
            2
        } else if len <= MAX_VL_LEN {
            let adjusted = len - 12_481;
            out[0] = 241 + (adjusted >> 16) as u8;
            out[1] = ((adjusted >> 8) & 0xFF) as u8;
            out[2] = (adjusted & 0xFF) as u8;
            3
        } else {
            0
        }
    }

    fn decode_vl(buf: &[u8], pos: usize) -> Result<(usize, usize), VlError> {
        if pos >= buf.len() {
            return Err(VlError::UnexpectedEof);
        }
        let b0 = buf[pos] as usize;
        if b0 <= 192 {
            Ok((b0, 1))
        } else if b0 <= 240 {
            if buf.len() - pos < 2 {
                return Err(VlError::UnexpectedEof);
            }
            let b1 = buf[pos + 1] as usize;
            Ok((193 + (b0 - 193) * 256 + b1, 2))
        } else if b0 <= 254 {
            if buf.len() - pos < 3 {
                return Err(VlError::UnexpectedEof);
            }
            let b1 = buf[pos + 1] as usize;
            let b2 = buf[pos + 2] as usize;
            let len = 12_481 + (b0 - 241) * 65_536 + b1 * 256 + b2;
            if len > MAX_VL_LEN {
                return Err(VlError::VlLengthTooLarge);
            }
            Ok((len, 3))
        } else {
            Err(VlError::InvalidVlLength)
        }
    }

    fn round_close_time(close_time: u32, resolution: u8) -> u32 {
        if close_time == 0 {
            return 0;
        }
        let res: u64 = if resolution == 0 {
            1
        } else {
            resolution as u64
        };
        let t: u64 = close_time as u64 + res / 2;
        let rounded: u64 = t - t % res;
        if rounded > 4_294_967_295 {
            4_294_967_295
        } else {
            rounded as u32
        }
    }

    fn eff_close_time(close_time: u32, resolution: u8, parent_close_time: u32) -> u32 {
        if close_time == 0 {
            return 0;
        }
        let rounded = Self::round_close_time(close_time, resolution);
        let floor: u32 = if parent_close_time == 4_294_967_295 {
            parent_close_time
        } else {
            parent_close_time + 1
        };
        if rounded > floor { rounded } else { floor }
    }

    fn after_fee(dx: u64, fee: u32) -> u64 {
        ((dx as u128) * ((FEE_UNITS - fee) as u128) / (FEE_UNITS as u128)) as u64
    }

    fn swap_out(x: u64, y: u64, dx: u64, fee: u32) -> u64 {
        let paid = Self::after_fee(dx, fee) as u128;
        let numerator = (y as u128) * paid;
        let denominator = (x as u128) + paid;
        (numerator / denominator) as u64
    }

    fn swap_out_checked(x: u64, y: u64, dx: u64, fee: u32) -> Option<u64> {
        if x == 0 || y == 0 || fee > MAX_FEE {
            None
        } else {
            Some(Self::swap_out(x, y, dx, fee))
        }
    }

    fn swap_out_fold(x: u64, y: u64, fee: u32, inputs: &[u64]) -> u64 {
        if x == 0 || y == 0 || fee > MAX_FEE {
            return 0;
        }
        let mut acc: u64 = 0;
        for &dx in inputs {
            acc ^= Self::swap_out(x, y, dx, fee);
        }
        acc
    }

    fn wide_mul(a: u64, b: u64) -> u128 {
        (a as u128) * (b as u128)
    }

    fn offers_cross(
        taker_gets: u64,
        taker_pays: u64,
        maker_gets: u64,
        maker_pays: u64,
        is_passive: bool,
    ) -> bool {
        if taker_gets == 0 || taker_pays == 0 || maker_gets == 0 || maker_pays == 0 {
            return false;
        }
        let ask = Self::wide_mul(maker_pays, taker_pays);
        let bid = Self::wide_mul(taker_gets, maker_gets);
        if is_passive { ask < bid } else { ask <= bid }
    }

    fn preview_deposit(assets: u64, total_assets: u64, total_shares: u64) -> Option<u64> {
        if total_assets == 0 {
            if total_shares != 0 || assets == 0 {
                None
            } else {
                Some(assets)
            }
        } else {
            let shares = (assets as u128) * (total_shares as u128) / (total_assets as u128);
            if shares == 0 || shares > (U64_MAX as u128) {
                None
            } else {
                Some(shares as u64)
            }
        }
    }
}
