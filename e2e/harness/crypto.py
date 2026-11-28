"""Canonical XRPL cryptographic primitives, Base58Check, key derivation, LedgerHeader, and Keylets.

Pure Python 3.12 stdlib + host-installed ``cryptography`` (for Ed25519).
Implements RFC 6979 deterministic low-S secp256k1 ECDSA and XRPL seed/family derivation.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519


class HashPrefix(bytes, Enum):
    """Canonical 4-byte big-endian XRPL HashPrefix domain separators."""

    TRANSACTION_ID = b"TXN\x00"  # 0x54584E00 - signed tx -> txid
    TX_NODE = b"SND\x00"         # 0x534E4400 - SHAMap tx+meta leaf
    LEAF_NODE = b"MLN\x00"       # 0x4D4C4E00 - SHAMap account state leaf
    INNER_NODE = b"MIN\x00"      # 0x4D494E00 - SHAMap inner node v1 (16*32B)
    INNER_NODE_V2 = b"INR\x00"   # 0x494E5200 - SHAMap inner node v2
    LEDGER_MASTER = b"LWR\x00"   # 0x4C575200 - 122B LedgerHeader hash
    TX_SIGN = b"STX\x00"         # 0x53545800 - single-sign tx
    TX_MULTI_SIGN = b"SMT\x00"   # 0x534D5400 - multi-sign tx
    VALIDATION = b"VAL\x00"      # 0x56414C00 - STValidation signing
    PROPOSAL = b"PRP\x00"        # 0x50525000 - ConsensusProposal signing
    MANIFEST = b"MAN\x00"        # 0x4D414E00 - Validator manifest signing


def sha512_half(data: bytes) -> bytes:
    """Return the first 32 bytes of SHA-512(data)."""
    return hashlib.sha512(data).digest()[:32]


def sha512_half_prefixed(prefix: HashPrefix | bytes, *chunks: bytes) -> bytes:
    """Compute sha512_half(prefix || chunks...) verifying 4-byte prefix."""
    prefix_bytes = bytes(prefix)
    if len(prefix_bytes) != 4:
        raise ValueError(f"HashPrefix must be 4 bytes, got {len(prefix_bytes)}")
    h = hashlib.sha512()
    h.update(prefix_bytes)
    for chunk in chunks:
        h.update(chunk)
    return h.digest()[:32]


def amendment_id(name: str) -> bytes:
    """Compute the 32-byte XRPL Amendment ID = sha512_half(ascii(name))."""
    return sha512_half(name.encode("ascii"))


# ---------------------------------------------------------------------------
# XRPL Base58Check & AccountId
# ---------------------------------------------------------------------------

XRPL_ALPHABET: str = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
_B58_MAP: dict[str, int] = {ch: idx for idx, ch in enumerate(XRPL_ALPHABET)}


class TokenType(IntEnum):
    ACCOUNT_ID = 0x00      # 20B -> 'r...'
    NODE_PUBLIC = 0x1C     # 33B -> 'n9...' / 'nH...'
    NODE_PRIVATE = 0x20    # 32B -> 'p...'
    FAMILY_SEED = 0x21     # 16B -> 's...'
    ACCOUNT_SECRET = 0x22  # 32B -> 'p...'
    ACCOUNT_PUBLIC = 0x23  # 33B -> 'a...'


TOKEN_PAYLOAD_LENGTHS: dict[TokenType, int] = {
    TokenType.ACCOUNT_ID: 20,
    TokenType.NODE_PUBLIC: 33,
    TokenType.NODE_PRIVATE: 32,
    TokenType.FAMILY_SEED: 16,
    TokenType.ACCOUNT_SECRET: 32,
    TokenType.ACCOUNT_PUBLIC: 33,
}


def base58_encode(raw: bytes) -> str:
    """Encode raw bytes using the XRPL Base58 alphabet preserving leading zero bytes."""
    zeros = 0
    for b in raw:
        if b == 0:
            zeros += 1
        else:
            break
    n = int.from_bytes(raw, "big")
    chars: list[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(XRPL_ALPHABET[rem])
    chars.reverse()
    return (XRPL_ALPHABET[0] * zeros) + "".join(chars)


def base58_decode(s: str) -> bytes:
    """Decode an XRPL Base58 string into raw bytes, rejecting invalid characters."""
    if not s:
        raise ValueError("Empty Base58 string")
    zeros = 0
    for ch in s:
        if ch == XRPL_ALPHABET[0]:
            zeros += 1
        else:
            break
    n = 0
    for ch in s:
        val = _B58_MAP.get(ch)
        if val is None:
            raise ValueError(f"Invalid XRPL Base58 character: {ch!r}")
        n = n * 58 + val
    # Only convert the non-leading-zero portion: note leading XRPL_ALPHABET[0] ('r') maps to 0
    # so accumulating over all chars produces the exact same integer n.
    body = b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")
    return (b"\x00" * zeros) + body


def _double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def base58check_encode(token_type: TokenType | int, payload: bytes) -> str:
    """Encode versioned payload with 4-byte double-SHA256 checksum in XRPL Base58Check."""
    ver = int(token_type)
    if ver in TOKEN_PAYLOAD_LENGTHS and len(payload) != TOKEN_PAYLOAD_LENGTHS[TokenType(ver)]:
        raise ValueError(
            f"Invalid payload length {len(payload)} for token type 0x{ver:02X} "
            f"(expected {TOKEN_PAYLOAD_LENGTHS[TokenType(ver)]})"
        )
    versioned = bytes([ver]) + payload
    checksum = _double_sha256(versioned)[:4]
    return base58_encode(versioned + checksum)


def base58check_decode(
    s: str, expected_type: TokenType | int | None = None
) -> tuple[int, bytes]:
    """Decode and verify XRPL Base58Check string -> (token_type, payload)."""
    raw = base58_decode(s)
    if len(raw) < 5:
        raise ValueError(f"Base58Check data too short: {len(raw)} bytes")
    body, chk = raw[:-4], raw[-4:]
    if _double_sha256(body)[:4] != chk:
        raise ValueError("Invalid Base58Check checksum")
    ver, payload = body[0], body[1:]
    if expected_type is not None:
        exp = int(expected_type)
        if ver != exp:
            raise ValueError(
                f"Unexpected Base58Check token type 0x{ver:02X}, expected 0x{exp:02X}"
            )
        if exp in TOKEN_PAYLOAD_LENGTHS and len(payload) != TOKEN_PAYLOAD_LENGTHS[TokenType(exp)]:
            raise ValueError(
                f"Invalid payload length {len(payload)} for token type 0x{exp:02X}"
            )
    return ver, payload


# Explorer 2 §0 aliases
b58_encode = base58check_encode
b58_decode = base58check_decode


def account_id_from_pubkey(pubkey33: bytes) -> bytes:
    """Compute 20-byte AccountId = RIPEMD160(SHA256(pubkey33))."""
    if len(pubkey33) != 33:
        raise ValueError(f"Expected 33-byte public key, got {len(pubkey33)} bytes")
    sha = hashlib.sha256(pubkey33).digest()
    return hashlib.new("ripemd160", sha).digest()


def derive_account_id(pubkey_or_keypair: bytes | Keypair) -> bytes:
    """Derive 20-byte AccountId from a 33-byte public key or Keypair."""
    if isinstance(pubkey_or_keypair, Keypair):
        return pubkey_or_keypair.account_id
    return account_id_from_pubkey(pubkey_or_keypair)


def encode_account_id(acct20: bytes) -> str:
    return base58check_encode(TokenType.ACCOUNT_ID, acct20)


def decode_account_id(addr: str) -> bytes:
    return base58check_decode(addr, TokenType.ACCOUNT_ID)[1]


def encode_node_public(pk33: bytes) -> str:
    return base58check_encode(TokenType.NODE_PUBLIC, pk33)


def decode_node_public(s: str) -> bytes:
    return base58check_decode(s, TokenType.NODE_PUBLIC)[1]


def encode_node_private(sk32: bytes) -> str:
    return base58check_encode(TokenType.NODE_PRIVATE, sk32)


def decode_node_private(s: str) -> bytes:
    return base58check_decode(s, TokenType.NODE_PRIVATE)[1]


def encode_account_public(pk33: bytes) -> str:
    return base58check_encode(TokenType.ACCOUNT_PUBLIC, pk33)


def decode_account_public(s: str) -> bytes:
    return base58check_decode(s, TokenType.ACCOUNT_PUBLIC)[1]


def encode_account_secret(sk32: bytes) -> str:
    return base58check_encode(TokenType.ACCOUNT_SECRET, sk32)


def decode_account_secret(s: str) -> bytes:
    return base58check_decode(s, TokenType.ACCOUNT_SECRET)[1]


def encode_seed(seed16: bytes) -> str:
    return base58check_encode(TokenType.FAMILY_SEED, seed16)


def decode_seed(s: str) -> bytes:
    return base58check_decode(s, TokenType.FAMILY_SEED)[1]


# ---------------------------------------------------------------------------
# Pure-Python secp256k1 (RFC 6979 low-S) & Ed25519 (cryptography)
# ---------------------------------------------------------------------------

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = SECP256K1_N // 2
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G = (SECP256K1_GX, SECP256K1_GY)

# Ed25519 subgroup order L (for canonical s < L verification)
ED25519_L = (1 << 252) + 27742317777372353535851937790883648493

_JPoint = tuple[int, int, int]  # Jacobian (X, Y, Z); Z == 0 represents infinity


def _j_double(pt: _JPoint) -> _JPoint:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    p = SECP256K1_P
    y1_sq = (y1 * y1) % p
    s = (4 * x1 * y1_sq) % p
    m = (3 * x1 * x1) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % p
    z3 = (2 * y1 * z1) % p
    return (x3, y3, z3)


def _j_add(p1: _JPoint, p2: _JPoint) -> _JPoint:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    p = SECP256K1_P
    z1_sq = (z1 * z1) % p
    z2_sq = (z2 * z2) % p
    u1 = (x1 * z2_sq) % p
    u2 = (x2 * z1_sq) % p
    s1 = (y1 * z2 * z2_sq) % p
    s2 = (y2 * z1 * z1_sq) % p
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _j_double(p1)
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    h_sq = (h * h) % p
    h_cu = (h_sq * h) % p
    v = (u1 * h_sq) % p
    x3 = (r * r - h_cu - 2 * v) % p
    y3 = (r * (v - x3) - s1 * h_cu) % p
    z3 = (h * z1 * z2) % p
    return (x3, y3, z3)


def _j_to_affine(pt: _JPoint) -> tuple[int, int] | None:
    x, y, z = pt
    if z == 0:
        return None
    p = SECP256K1_P
    z_inv = pow(z, p - 2, p)
    z_inv2 = (z_inv * z_inv) % p
    z_inv3 = (z_inv2 * z_inv) % p
    return ((x * z_inv2) % p, (y * z_inv3) % p)


def point_mul(k: int, point: tuple[int, int] = _SECP256K1_G) -> tuple[int, int] | None:
    """Multiply affine secp256k1 point by scalar k using Jacobian coordinates."""
    k %= SECP256K1_N
    if k == 0:
        return None
    acc: _JPoint = (0, 1, 0)
    addend: _JPoint = (point[0], point[1], 1)
    while k:
        if k & 1:
            acc = _j_add(acc, addend)
        addend = _j_double(addend)
        k >>= 1
    return _j_to_affine(acc)


def point_compress(pt: tuple[int, int]) -> bytes:
    """Compress affine secp256k1 point to 33-byte SEC1 form."""
    x, y = pt
    prefix = 0x03 if (y & 1) else 0x02
    return bytes([prefix]) + x.to_bytes(32, "big")


def point_decompress(pk33: bytes) -> tuple[int, int]:
    """Decompress 33-byte SEC1 secp256k1 public key to affine (x, y)."""
    if len(pk33) != 33 or pk33[0] not in (0x02, 0x03):
        raise ValueError("Invalid compressed secp256k1 public key")
    p = SECP256K1_P
    x = int.from_bytes(pk33[1:], "big")
    if x >= p:
        raise ValueError("secp256k1 x coordinate out of field range")
    y2 = (pow(x, 3, p) + 7) % p
    y = pow(y2, (p + 1) // 4, p)
    if (y * y) % p != y2:
        raise ValueError("Point not on secp256k1 curve")
    if (y & 1) != (pk33[0] & 1):
        y = p - y
    return (x, y)


def secp256k1_pubkey_from_priv(sk32: bytes) -> bytes:
    """Derive 33-byte compressed secp256k1 public key from 32-byte secret key."""
    if len(sk32) != 32:
        raise ValueError(f"Expected 32-byte secret key, got {len(sk32)}")
    d = int.from_bytes(sk32, "big")
    if not (1 <= d < SECP256K1_N):
        raise ValueError("secp256k1 secret key out of range [1, N-1]")
    pt = point_mul(d, _SECP256K1_G)
    if pt is None:
        raise ValueError("Invalid secp256k1 secret key")
    return point_compress(pt)


def _hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def rfc6979_sign(priv_int: int, digest32: bytes) -> tuple[int, int]:
    """Generate deterministic RFC 6979 low-S ECDSA signature (r, s) over 32B digest."""
    if len(digest32) != 32:
        raise ValueError(f"Expected 32-byte digest, got {len(digest32)}")
    if not (1 <= priv_int < SECP256K1_N):
        raise ValueError("Private scalar out of range")
    x_bytes = priv_int.to_bytes(32, "big")
    z_raw = int.from_bytes(digest32, "big")
    h1 = z_raw % SECP256K1_N
    h1_bytes = h1.to_bytes(32, "big")

    v = b"\x01" * 32
    k_mac = b"\x00" * 32
    k_mac = _hmac_sha256(k_mac, v + b"\x00" + x_bytes + h1_bytes)
    v = _hmac_sha256(k_mac, v)
    k_mac = _hmac_sha256(k_mac, v + b"\x01" + x_bytes + h1_bytes)
    v = _hmac_sha256(k_mac, v)

    while True:
        v = _hmac_sha256(k_mac, v)
        k = int.from_bytes(v, "big")
        if 1 <= k < SECP256K1_N:
            pt = point_mul(k, _SECP256K1_G)
            if pt is not None:
                r = pt[0] % SECP256K1_N
                if r != 0:
                    s = (pow(k, -1, SECP256K1_N) * (z_raw + r * priv_int)) % SECP256K1_N
                    if s != 0:
                        if s > SECP256K1_HALF_N:
                            s = SECP256K1_N - s
                        return (r, s)
        k_mac = _hmac_sha256(k_mac, v + b"\x00")
        v = _hmac_sha256(k_mac, v)


def rfc6979_k(priv_int: int, digest32: bytes) -> int:
    """Return the RFC 6979 deterministic nonce k (first valid candidate) for diagnostics/tests."""
    if len(digest32) != 32:
        raise ValueError("Expected 32-byte digest")
    x_bytes = priv_int.to_bytes(32, "big")
    h1_bytes = (int.from_bytes(digest32, "big") % SECP256K1_N).to_bytes(32, "big")
    v = b"\x01" * 32
    k_mac = b"\x00" * 32
    k_mac = _hmac_sha256(k_mac, v + b"\x00" + x_bytes + h1_bytes)
    v = _hmac_sha256(k_mac, v)
    k_mac = _hmac_sha256(k_mac, v + b"\x01" + x_bytes + h1_bytes)
    v = _hmac_sha256(k_mac, v)
    while True:
        v = _hmac_sha256(k_mac, v)
        k = int.from_bytes(v, "big")
        if 1 <= k < SECP256K1_N:
            pt = point_mul(k, _SECP256K1_G)
            if pt is not None and (pt[0] % SECP256K1_N) != 0:
                return k
        k_mac = _hmac_sha256(k_mac, v + b"\x00")
        v = _hmac_sha256(k_mac, v)


def encode_der_int(val: int) -> bytes:
    """Encode positive integer as minimal canonical ASN.1 DER INTEGER value bytes."""
    if val <= 0:
        raise ValueError("DER signature integer must be positive")
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return raw


def encode_der_sig(r: int, s: int) -> bytes:
    """Encode (r, s) as canonical ASN.1 DER ECDSA signature."""
    rb = encode_der_int(r)
    sb = encode_der_int(s)
    body = b"\x02" + bytes([len(rb)]) + rb + b"\x02" + bytes([len(sb)]) + sb
    return b"\x30" + bytes([len(body)]) + body


def decode_der_sig(sig: bytes, require_fully_canonical: bool = True) -> tuple[int, int]:
    """Decode and strictly validate canonical XRPL DER ECDSA signature -> (r, s)."""
    if not (8 <= len(sig) <= 72):
        raise ValueError(f"Invalid DER signature length: {len(sig)}")
    if sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise ValueError("Invalid DER SEQUENCE header")

    def _parse_int(pos: int) -> tuple[int, int]:
        if pos + 2 > len(sig) or sig[pos] != 0x02:
            raise ValueError("Expected DER INTEGER tag 0x02")
        ilen = sig[pos + 1]
        pos += 2
        if ilen == 0 or ilen > 33 or pos + ilen > len(sig):
            raise ValueError("Invalid DER INTEGER length")
        ibytes = sig[pos : pos + ilen]
        if ibytes[0] & 0x80:
            raise ValueError("Negative DER INTEGER not allowed")
        if ilen == 1 and ibytes[0] == 0:
            raise ValueError("Zero DER INTEGER not allowed")
        if ilen > 1 and ibytes[0] == 0 and (ibytes[1] & 0x80) == 0:
            raise ValueError("Non-minimal DER INTEGER padding")
        return int.from_bytes(ibytes, "big"), pos + ilen

    r, pos = _parse_int(2)
    s, pos = _parse_int(pos)
    if pos != len(sig):
        raise ValueError("Trailing bytes after DER signature")
    if not (1 <= r < SECP256K1_N and 1 <= s < SECP256K1_N):
        raise ValueError("DER (r, s) out of curve order")
    if require_fully_canonical and s > SECP256K1_HALF_N:
        raise ValueError("Non-canonical high-S ECDSA signature")
    return (r, s)


def secp256k1_sign_digest(sk32: bytes, digest32: bytes) -> bytes:
    """Sign a 32-byte digest with RFC 6979 low-S secp256k1 ECDSA -> DER bytes."""
    if len(sk32) != 32:
        raise ValueError(f"Expected 32-byte secret key, got {len(sk32)}")
    priv_int = int.from_bytes(sk32, "big")
    r, s = rfc6979_sign(priv_int, digest32)
    return encode_der_sig(r, s)


def malleate_secp256k1_high_s(sig_der: bytes) -> bytes:
    """Flip a canonical secp256k1 DER signature to its high-S (s > N/2) malleated form."""
    r, s = decode_der_sig(sig_der, require_fully_canonical=False)
    high_s = s if s > SECP256K1_HALF_N else (SECP256K1_N - s)
    if high_s <= SECP256K1_HALF_N:
        raise ValueError("Failed to construct high-S secp256k1 signature")
    return encode_der_sig(r, high_s)


def secp256k1_sign_digest_high_s(sk32: bytes, digest32: bytes) -> bytes:
    """Sign a 32-byte digest with secp256k1 and malleate to high-S (s > N/2) DER bytes."""
    return malleate_secp256k1_high_s(secp256k1_sign_digest(sk32, digest32))


def corrupt_base58check(s: str) -> str:
    """Corrupt the trailing Base58 character (keeping valid XRPL alphabet chars) to break checksum."""
    if not s:
        raise ValueError("Cannot corrupt empty Base58Check string")
    for ch in s:
        if ch not in _B58_MAP:
            raise ValueError(f"Invalid XRPL Base58 character: {ch!r}")
    last_idx = _B58_MAP[s[-1]]
    replacement = XRPL_ALPHABET[(last_idx + 1) % len(XRPL_ALPHABET)]
    return s[:-1] + replacement


def secp256k1_verify_digest(
    pk33: bytes,
    digest32: bytes,
    sig_der: bytes,
    require_fully_canonical: bool = True,
) -> bool:
    """Verify DER ECDSA signature over 32-byte digest against 33-byte secp256k1 pubkey."""
    if len(digest32) != 32:
        return False
    try:
        q = point_decompress(pk33)
        r, s = decode_der_sig(sig_der, require_fully_canonical=require_fully_canonical)
    except ValueError:
        return False

    z = int.from_bytes(digest32, "big") % SECP256K1_N
    w = pow(s, -1, SECP256K1_N)
    u1 = (z * w) % SECP256K1_N
    u2 = (r * w) % SECP256K1_N

    p1 = point_mul(u1, _SECP256K1_G)
    p2 = point_mul(u2, q)
    j1: _JPoint = (p1[0], p1[1], 1) if p1 is not None else (0, 1, 0)
    j2: _JPoint = (p2[0], p2[1], 1) if p2 is not None else (0, 1, 0)
    pt = _j_to_affine(_j_add(j1, j2))
    if pt is None:
        return False
    return (pt[0] % SECP256K1_N) == r


# ---------------------------------------------------------------------------
# Ed25519 (0xED prefixed 33B pubkeys)
# ---------------------------------------------------------------------------

def ed25519_pubkey_from_priv(sk32: bytes) -> bytes:
    """Derive 33-byte (0xED || raw32) Ed25519 public key from 32-byte seed."""
    if len(sk32) != 32:
        raise ValueError(f"Expected 32-byte Ed25519 secret key, got {len(sk32)}")
    raw_pub = ed25519.Ed25519PrivateKey.from_private_bytes(sk32).public_key().public_bytes_raw()
    return b"\xed" + raw_pub


def ed25519_sign(sk32: bytes, msg: bytes) -> bytes:
    """Sign raw message bytes with Ed25519 -> 64-byte signature."""
    if len(sk32) != 32:
        raise ValueError(f"Expected 32-byte Ed25519 secret key, got {len(sk32)}")
    return ed25519.Ed25519PrivateKey.from_private_bytes(sk32).sign(msg)


def ed25519_verify(pk33: bytes, msg: bytes, sig64: bytes) -> bool:
    """Verify 64-byte Ed25519 signature with canonical S < L check."""
    if len(pk33) != 33 or pk33[0] != 0xED or len(sig64) != 64:
        return False
    s_int = int.from_bytes(sig64[32:], "little")
    if s_int >= ED25519_L:
        return False
    try:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(pk33[1:])
        pub.verify(sig64, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------------------
# XRPL Seed & Keypair Derivation
# ---------------------------------------------------------------------------

class KeyType(str, Enum):
    SECP256K1 = "secp256k1"
    ED25519 = "ed25519"


@dataclass(frozen=True)
class Keypair:
    key_type: KeyType
    public_key: bytes  # 33 bytes (0x02/0x03 or 0xED)
    secret_key: bytes  # 32 bytes

    @property
    def account_id(self) -> bytes:
        return account_id_from_pubkey(self.public_key)

    @property
    def classic_address(self) -> str:
        return encode_account_id(self.account_id)

    @property
    def node_public_b58(self) -> str:
        return encode_node_public(self.public_key)

    @property
    def node_private_b58(self) -> str:
        return encode_node_private(self.secret_key)

    @property
    def account_public_b58(self) -> str:
        return encode_account_public(self.public_key)

    @property
    def account_secret_b58(self) -> str:
        return encode_account_secret(self.secret_key)

    def sign_prefixed(self, prefix: HashPrefix | bytes, payload: bytes) -> bytes:
        return sign_prefixed(self, prefix, payload)

    def sign_digest(self, digest32: bytes) -> bytes:
        """Sign a 32-byte digest directly (used for secp256k1 Session-Signature)."""
        if self.key_type != KeyType.SECP256K1:
            raise ValueError("sign_digest is only valid for secp256k1 keys")
        return secp256k1_sign_digest(self.secret_key, digest32)

    def verify_prefixed(
        self,
        prefix: HashPrefix | bytes,
        payload: bytes,
        sig: bytes,
        require_fully_canonical: bool = True,
    ) -> bool:
        return verify_prefixed(
            self.public_key,
            prefix,
            payload,
            sig,
            require_fully_canonical=require_fully_canonical,
        )


def seed_from_passphrase(passphrase: str) -> bytes:
    """Derive 16-byte XRPL family seed from a UTF-8 passphrase."""
    return sha512_half(passphrase.encode("utf-8"))[:16]


def generate_seed() -> bytes:
    """Generate a cryptographically random 16-byte XRPL family seed."""
    return secrets.token_bytes(16)


def _resolve_seed16(seed_or_passphrase: bytes | str) -> bytes:
    if isinstance(seed_or_passphrase, bytes):
        if len(seed_or_passphrase) != 16:
            raise ValueError(f"Expected 16-byte seed, got {len(seed_or_passphrase)}")
        return seed_or_passphrase
    # Check if Base58Check FamilySeed string ('s...')
    if seed_or_passphrase.startswith("s"):
        try:
            return decode_seed(seed_or_passphrase)
        except ValueError:
            pass
    return seed_from_passphrase(seed_or_passphrase)


def derive_secp256k1_root(seed16: bytes) -> bytes:
    """Derive 32-byte root/generator secret key from 16-byte seed."""
    if len(seed16) != 16:
        raise ValueError(f"Expected 16-byte seed, got {len(seed16)}")
    for seq in range(128):
        cand = sha512_half(seed16 + seq.to_bytes(4, "big"))
        val = int.from_bytes(cand, "big")
        if 1 <= val < SECP256K1_N:
            return cand
    raise RuntimeError("Failed to derive secp256k1 root key within 128 iterations")


def derive_node_keypair(
    seed_or_passphrase: bytes | str, key_type: KeyType = KeyType.SECP256K1
) -> Keypair:
    """Derive validator/node keypair (no family tweak for secp256k1)."""
    seed16 = _resolve_seed16(seed_or_passphrase)
    if key_type == KeyType.ED25519:
        sk32 = sha512_half(seed16)
        pk33 = ed25519_pubkey_from_priv(sk32)
        return Keypair(KeyType.ED25519, pk33, sk32)
    if key_type == KeyType.SECP256K1:
        sk32 = derive_secp256k1_root(seed16)
        pk33 = secp256k1_pubkey_from_priv(sk32)
        return Keypair(KeyType.SECP256K1, pk33, sk32)
    raise ValueError(f"Unsupported key_type: {key_type}")


def derive_account_keypair(
    seed_or_passphrase: bytes | str,
    key_type: KeyType = KeyType.SECP256K1,
    ordinal: int = 0,
) -> Keypair:
    """Derive XRPL account keypair (secp256k1 family derivation or Ed25519)."""
    seed16 = _resolve_seed16(seed_or_passphrase)
    if key_type == KeyType.ED25519:
        return derive_node_keypair(seed16, KeyType.ED25519)
    if key_type == KeyType.SECP256K1:
        root_sk = int.from_bytes(derive_secp256k1_root(seed16), "big")
        gen_pk33 = secp256k1_pubkey_from_priv(root_sk.to_bytes(32, "big"))
        ord_be = ordinal.to_bytes(4, "big")
        for subseq in range(128):
            tweak_b = sha512_half(gen_pk33 + ord_be + subseq.to_bytes(4, "big"))
            tweak = int.from_bytes(tweak_b, "big")
            if 1 <= tweak < SECP256K1_N:
                acct_sk = (root_sk + tweak) % SECP256K1_N
                if acct_sk != 0:
                    sk32 = acct_sk.to_bytes(32, "big")
                    pk33 = secp256k1_pubkey_from_priv(sk32)
                    return Keypair(KeyType.SECP256K1, pk33, sk32)
        raise RuntimeError("Failed to derive secp256k1 account key within 128 iterations")
    raise ValueError(f"Unsupported key_type: {key_type}")


def sign_prefixed(keypair: Keypair, prefix: HashPrefix | bytes, payload: bytes) -> bytes:
    """Sign prefixed payload according to XRPL Ed25519 (raw) or secp256k1 (sha512_half) rules."""
    prefix_bytes = bytes(prefix)
    if len(prefix_bytes) != 4:
        raise ValueError(f"HashPrefix must be 4 bytes, got {len(prefix_bytes)}")
    if keypair.key_type == KeyType.ED25519:
        return ed25519_sign(keypair.secret_key, prefix_bytes + payload)
    if keypair.key_type == KeyType.SECP256K1:
        digest = sha512_half_prefixed(prefix_bytes, payload)
        return secp256k1_sign_digest(keypair.secret_key, digest)
    raise ValueError(f"Unsupported key_type: {keypair.key_type}")


def verify_prefixed(
    pubkey33: bytes,
    prefix: HashPrefix | bytes,
    payload: bytes,
    sig: bytes,
    require_fully_canonical: bool = True,
) -> bool:
    """Verify XRPL prefixed signature dispatching on 0xED (Ed25519) vs 0x02/0x03 (secp256k1)."""
    prefix_bytes = bytes(prefix)
    if len(prefix_bytes) != 4 or len(pubkey33) != 33:
        return False
    if pubkey33[0] == 0xED:
        return ed25519_verify(pubkey33, prefix_bytes + payload, sig)
    if pubkey33[0] in (0x02, 0x03):
        digest = sha512_half_prefixed(prefix_bytes, payload)
        return secp256k1_verify_digest(
            pubkey33,
            digest,
            sig,
            require_fully_canonical=require_fully_canonical,
        )
    return False


# ---------------------------------------------------------------------------
# 122-Byte LWR\0 LedgerHeader Hash
# ---------------------------------------------------------------------------

_LEDGER_BODY_STRUCT = struct.Struct(">IQ32s32s32sIIBB")  # 118 bytes


@dataclass(frozen=True)
class LedgerHeader:
    seq: int                     # u32 BE
    drops: int                   # u64 BE
    parent_hash: bytes           # 32B
    tx_hash: bytes               # 32B
    account_hash: bytes          # 32B
    parent_close_time: int       # u32 BE (Ripple epoch)
    close_time: int              # u32 BE (Ripple epoch)
    close_time_resolution: int   # u8
    close_flags: int             # u8

    def serialize_body(self) -> bytes:
        """Serialize the 118-byte LedgerHeader body (without 4B LWR\\0 prefix)."""
        for name, val in (
            ("parent_hash", self.parent_hash),
            ("tx_hash", self.tx_hash),
            ("account_hash", self.account_hash),
        ):
            if len(val) != 32:
                raise ValueError(f"{name} must be 32 bytes, got {len(val)}")
        return _LEDGER_BODY_STRUCT.pack(
            self.seq,
            self.drops,
            self.parent_hash,
            self.tx_hash,
            self.account_hash,
            self.parent_close_time,
            self.close_time,
            self.close_time_resolution,
            self.close_flags,
        )

    @classmethod
    def deserialize_body(cls, body: bytes) -> LedgerHeader:
        if len(body) != 118:
            raise ValueError(f"Expected 118-byte LedgerHeader body, got {len(body)}")
        (
            seq,
            drops,
            parent_hash,
            tx_hash,
            account_hash,
            parent_close_time,
            close_time,
            close_time_resolution,
            close_flags,
        ) = _LEDGER_BODY_STRUCT.unpack(body)
        return cls(
            seq=seq,
            drops=drops,
            parent_hash=parent_hash,
            tx_hash=tx_hash,
            account_hash=account_hash,
            parent_close_time=parent_close_time,
            close_time=close_time,
            close_time_resolution=close_time_resolution,
            close_flags=close_flags,
        )

    def compute_hash(self) -> bytes:
        """Compute 32-byte LedgerHash = sha512_half(LWR\\0 || 118B body)."""
        return sha512_half_prefixed(HashPrefix.LEDGER_MASTER, self.serialize_body())


def compute_ledger_header_hash(header: LedgerHeader) -> bytes:
    """Compute the 122-byte LWR\\0 LedgerHeader hash."""
    return header.compute_hash()


def ledger_header_from_rpc(ledger_obj: dict[str, Any]) -> LedgerHeader:
    """Construct LedgerHeader from a `ledger` RPC response's `ledger` object."""
    seq = int(ledger_obj.get("ledger_index", ledger_obj.get("seqNum", 0)))
    drops = int(ledger_obj["total_coins"])
    parent_hash = bytes.fromhex(ledger_obj["parent_hash"])
    tx_hash = bytes.fromhex(ledger_obj["transaction_hash"])
    account_hash = bytes.fromhex(ledger_obj["account_hash"])
    parent_close_time = int(ledger_obj.get("parent_close_time", 0))
    close_time = int(ledger_obj.get("close_time", 0))
    close_time_resolution = int(ledger_obj.get("close_time_resolution", 10))
    close_flags = int(ledger_obj.get("close_flags", 0))
    return LedgerHeader(
        seq=seq,
        drops=drops,
        parent_hash=parent_hash,
        tx_hash=tx_hash,
        account_hash=account_hash,
        parent_close_time=parent_close_time,
        close_time=close_time,
        close_time_resolution=close_time_resolution,
        close_flags=close_flags,
    )


# ---------------------------------------------------------------------------
# All 12 Canonical Keylet Derivations (Indexes.cpp)
# ---------------------------------------------------------------------------

def _as_acct20(acct: bytes | str) -> bytes:
    if isinstance(acct, bytes):
        if len(acct) != 20:
            raise ValueError(f"Expected 20-byte AccountId, got {len(acct)}")
        return acct
    if len(acct) == 40:
        try:
            return bytes.fromhex(acct)
        except ValueError:
            pass
    return decode_account_id(acct)


def _as_currency20(cur: bytes | str) -> bytes:
    if isinstance(cur, bytes):
        if len(cur) != 20:
            raise ValueError(f"Expected 20-byte Currency, got {len(cur)}")
        return cur
    if len(cur) == 3:
        if cur == "XRP":
            return b"\x00" * 20
        return b"\x00" * 12 + cur.encode("ascii") + b"\x00" * 5
    if len(cur) == 40:
        return bytes.fromhex(cur)
    raise ValueError(f"Invalid currency specifier: {cur!r}")


def keylet_account(acct: bytes | str) -> bytes:
    return sha512_half(b"\x00a" + _as_acct20(acct))


def keylet_ripple_state(acc1: bytes | str, acc2: bytes | str, cur: bytes | str) -> bytes:
    a1 = _as_acct20(acc1)
    a2 = _as_acct20(acc2)
    low, high = (a1, a2) if a1 < a2 else (a2, a1)
    return sha512_half(b"\x00r" + low + high + _as_currency20(cur))


def keylet_offer(acct: bytes | str, seq: int) -> bytes:
    return sha512_half(b"\x00o" + _as_acct20(acct) + seq.to_bytes(4, "big"))


def keylet_owner_dir(acct: bytes | str) -> bytes:
    return sha512_half(b"\x00O" + _as_acct20(acct))


def keylet_escrow(acct: bytes | str, seq: int) -> bytes:
    return sha512_half(b"\x00u" + _as_acct20(acct) + seq.to_bytes(4, "big"))


def keylet_paychan(src: bytes | str, dst: bytes | str, seq: int) -> bytes:
    return sha512_half(b"\x00x" + _as_acct20(src) + _as_acct20(dst) + seq.to_bytes(4, "big"))


def keylet_check(acct: bytes | str, seq: int) -> bytes:
    return sha512_half(b"\x00C" + _as_acct20(acct) + seq.to_bytes(4, "big"))


def keylet_ticket(acct: bytes | str, seq: int) -> bytes:
    return sha512_half(b"\x00T" + _as_acct20(acct) + seq.to_bytes(4, "big"))


def keylet_signers(acct: bytes | str) -> bytes:
    return sha512_half(b"\x00S" + _as_acct20(acct) + b"\x00\x00\x00\x00")


def keylet_amendments() -> bytes:
    return sha512_half(b"\x00f")


def keylet_fees() -> bytes:
    return sha512_half(b"\x00e")


def keylet_skip_list(ledger_seq: int | None = None) -> bytes:
    if ledger_seq is None:
        return sha512_half(b"\x00s")
    return sha512_half(b"\x00s" + (ledger_seq >> 16).to_bytes(4, "big"))


class Keylet:
    """Namespace wrapper exposing all 12 canonical XRPL keylet derivations."""

    account = staticmethod(keylet_account)
    ripple_state = staticmethod(keylet_ripple_state)
    offer = staticmethod(keylet_offer)
    owner_dir = staticmethod(keylet_owner_dir)
    escrow = staticmethod(keylet_escrow)
    paychan = staticmethod(keylet_paychan)
    check = staticmethod(keylet_check)
    ticket = staticmethod(keylet_ticket)
    signers = staticmethod(keylet_signers)
    amendments = staticmethod(keylet_amendments)
    fees = staticmethod(keylet_fees)
    skip_list = staticmethod(keylet_skip_list)
