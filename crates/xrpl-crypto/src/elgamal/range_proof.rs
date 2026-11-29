//! Verification half of mpt-crypto 1.0.2's `bulletproof_aggregated.c`.
//! This is its wire format, generator derivation and Fiat–Shamir transcript,
//! not a generic Bulletproof verifier. Only the 64-bit, one-/two-value cases
//! accepted by `mpt_verify_aggregated_bulletproof` are supported.

use super::{nonzero_scalar, parse_point, reduce_challenge, EC_POINT_LEN};
use k256::elliptic_curve::{group::Group, sec1::ToEncodedPoint};
use k256::{ProjectivePoint as Point, Scalar};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const G: Point = Point::GENERATOR;
const BITS: usize = 64;
pub(super) const SINGLE_RANGE_PROOF_LEN: usize = 688;

pub(super) fn nonidentity(point: Point) -> Option<Point> {
    (!bool::from(point.is_identity())).then_some(point)
}

pub(super) fn hash_point(hash: &mut Sha256, point: Point) -> Option<()> {
    hash.update(
        nonidentity(point)?
            .to_affine()
            .to_encoded_point(true)
            .as_bytes(),
    );
    Some(())
}

/// `secp256k1_mpt_hash_to_point_nums`: hash-to-x, try and increment, even Y.
fn nums(label: &[u8], index: u32) -> Option<Point> {
    let hash = Sha256::new()
        .chain_update(b"MPT_BULLETPROOF_V1_NUMS")
        .chain_update(b"secp256k1")
        .chain_update(label)
        .chain_update(index.to_be_bytes());
    let mut bytes = [2; EC_POINT_LEN];
    for counter in 0..u32::MAX {
        bytes[1..].copy_from_slice(&hash.clone().chain_update(counter.to_be_bytes()).finalize());
        if let Some(point) = parse_point(&bytes) {
            return Some(point);
        }
    }
    None
}

pub(super) fn pedersen_h() -> Option<Point> {
    static H: OnceLock<Option<Point>> = OnceLock::new();
    *H.get_or_init(|| nums(b"H", 0))
}

struct Generators {
    g: Vec<Point>,
    h: Vec<Point>,
    u: Point,
    digest: [u8; 32],
}

fn generators(count: usize) -> Option<&'static Generators> {
    static SINGLE: OnceLock<Option<Generators>> = OnceLock::new();
    static DOUBLE: OnceLock<Option<Generators>> = OnceLock::new();
    let cache = match count {
        1 => &SINGLE,
        2 => &DOUBLE,
        _ => return None,
    };
    cache
        .get_or_init(|| {
            let n = (BITS * count) as u32;
            let g = (0..n)
                .map(|i| nums(b"BP_G", i))
                .collect::<Option<Vec<_>>>()?;
            let h = (0..n)
                .map(|i| nums(b"BP_H", i))
                .collect::<Option<Vec<_>>>()?;
            let mut hash = Sha256::new();
            hash_point(&mut hash, pedersen_h()?)?;
            for &point in g.iter().chain(&h) {
                hash_point(&mut hash, point)?;
            }
            Some(Generators {
                g,
                h,
                u: nums(b"BP_U", 0)?,
                digest: hash.finalize().into(),
            })
        })
        .as_ref()
}

fn challenge(hash: Sha256) -> Option<Scalar> {
    let scalar = reduce_challenge(hash);
    (!bool::from(scalar.is_zero())).then_some(scalar)
}

/// `secp256k1_ec_pubkey_combine` rejects infinity at each call, not just at the
/// end of verification. Keep the reference's grouping of point sums.
fn add_nonzero_term(acc: Point, point: Point, factor: Scalar) -> Option<Point> {
    if bool::from(factor.is_zero()) {
        Some(acc)
    } else {
        nonidentity(acc + point * factor)
    }
}

pub(super) fn verify(proof: &[u8], commitments: &[Point], context: &[u8; 32]) -> bool {
    verify_inner(proof, commitments, context).unwrap_or(false)
}

fn verify_inner(proof: &[u8], commitments: &[Point], context: &[u8; 32]) -> Option<bool> {
    let m = commitments.len();
    let rounds = match m {
        1 => 6,
        2 => 7,
        _ => return None,
    };
    let point_count = 4 + 2 * rounds;
    if proof.len() != point_count * EC_POINT_LEN + 5 * 32 {
        return None;
    }
    let (points, scalars) = proof.split_at(point_count * EC_POINT_LEN);
    let mut points = points.as_chunks::<EC_POINT_LEN>().0.iter();
    let (a_bytes, s_bytes, t1_bytes, t2_bytes) = (
        points.next()?,
        points.next()?,
        points.next()?,
        points.next()?,
    );
    let a = parse_point(a_bytes)?;
    let s = parse_point(s_bytes)?;
    let t1 = parse_point(t1_bytes)?;
    let t2 = parse_point(t2_bytes)?;
    let lr = points
        .map(|bytes| parse_point(bytes).map(|point| (bytes.as_slice(), point)))
        .collect::<Option<Vec<_>>>()?;
    let (left, right) = lr.split_at(rounds);
    let mut scalars = scalars
        .as_chunks::<32>()
        .0
        .iter()
        .map(|s| nonzero_scalar(s));
    let a_final = scalars.next()??;
    let b_final = scalars.next()??;
    let t_hat = scalars.next()??;
    let tau_x = scalars.next()??;
    let mu = scalars.next()??;

    let gens = generators(m)?;
    let h = pedersen_h()?;
    let mut prefix = Sha256::new()
        .chain_update(b"MPT_BULLETPROOF_RANGE")
        .chain_update(gens.digest)
        .chain_update((BITS as u32).to_be_bytes())
        .chain_update((m as u32).to_be_bytes());
    for &commitment in commitments {
        hash_point(&mut prefix, commitment)?;
    }
    let prefix = prefix.chain_update(a_bytes).chain_update(s_bytes);
    let y = challenge(prefix.clone().chain_update(context))?;
    let z = challenge(prefix.chain_update(y.to_bytes()).chain_update(context))?;
    let x = challenge(
        Sha256::new()
            .chain_update(a_bytes)
            .chain_update(s_bytes)
            .chain_update(y.to_bytes())
            .chain_update(z.to_bytes())
            .chain_update(t1_bytes)
            .chain_update(t2_bytes)
            .chain_update(context),
    )?;

    // Polynomial identity: t_hat*G + tau_x*H = sum_j z^(j+2)*V_j + delta*G + x*T1 + x²*T2.
    let n = BITS * m;
    let sum_y = powers(y)
        .take(n)
        .fold(Scalar::ZERO, |sum, power| sum + power);
    let z2 = z.square();
    let z_weights: Vec<_> = powers(z).skip(2).take(m).collect();
    let mut delta = (z - z2) * sum_y;
    let mut rhs = Point::IDENTITY;
    for (&weight, &commitment) in z_weights.iter().zip(commitments) {
        delta -= z * weight * Scalar::from(u64::MAX); // sum of the 64 binary weights
        rhs = add_nonzero_term(rhs, commitment, weight)?;
    }
    rhs = add_nonzero_term(rhs, G, delta)?;
    rhs = add_nonzero_term(rhs, t1, x)?;
    rhs = add_nonzero_term(rhs, t2, x.square())?;
    if nonidentity(G * t_hat + h * tau_x)? != rhs {
        return Some(false);
    }

    // Reconstruct P in the reference's order and fold P and both generator vectors.
    let mut last: [u8; 32] = Sha256::new()
        .chain_update(a_bytes)
        .chain_update(s_bytes)
        .chain_update(t1_bytes)
        .chain_update(t2_bytes)
        .chain_update(y.to_bytes())
        .chain_update(z.to_bytes())
        .chain_update(x.to_bytes())
        .chain_update(t_hat.to_bytes())
        .chain_update(context)
        .finalize()
        .into();
    let ux = challenge(
        Sha256::new()
            .chain_update(last)
            .chain_update(t_hat.to_bytes()),
    )?;
    let mut p = nonidentity(a + s * x)?;
    let y_inverse = Option::<Scalar>::from(y.invert())?;
    for (i, y_inv) in powers(y_inverse).take(n).enumerate() {
        p = add_nonzero_term(p, gens.g[i], -z)?;
        let binary_weight = Scalar::from(1u64 << (i % BITS));
        p = add_nonzero_term(
            p,
            gens.h[i],
            z + y_inv * z_weights[i / BITS] * binary_weight,
        )?;
    }
    p = add_nonzero_term(p, gens.u, t_hat * ux)?;
    p = add_nonzero_term(p, h, -mu)?;

    let mut g_weights = vec![Scalar::ONE];
    let mut h_weights = vec![Scalar::ONE];
    for (&(l_bytes, l), &(r_bytes, r)) in left.iter().zip(right) {
        let u = challenge(
            Sha256::new()
                .chain_update(last)
                .chain_update(l_bytes)
                .chain_update(r_bytes),
        )?;
        last = u.to_bytes().into();
        let u_inv = Option::<Scalar>::from(u.invert())?;
        p = nonidentity(p + l * u.square() + r * u_inv.square())?;
        g_weights = g_weights
            .into_iter()
            .flat_map(|w| [w * u_inv, w * u])
            .collect();
        h_weights = h_weights
            .into_iter()
            .flat_map(|w| [w * u, w * u_inv])
            .collect();
    }
    let fold = |points: &[Point], weights: &mut dyn Iterator<Item = Scalar>| {
        points
            .iter()
            .zip(weights)
            .try_fold(Point::IDENTITY, |acc, (&point, weight)| {
                add_nonzero_term(acc, point, weight)
            })
    };
    let g_final = fold(&gens.g, &mut g_weights.into_iter())?;
    let h_final = fold(
        &gens.h,
        &mut h_weights
            .into_iter()
            .zip(powers(y_inverse))
            .map(|(w, y_inv)| w * y_inv),
    )?;
    let rhs = nonidentity(g_final * a_final + h_final * b_final)?;
    let rhs = add_nonzero_term(rhs, gens.u, a_final * b_final * ux)?;
    Some(p == rhs)
}

fn powers(base: Scalar) -> impl Iterator<Item = Scalar> {
    std::iter::successors(Some(Scalar::ONE), move |power| Some(*power * base))
}
