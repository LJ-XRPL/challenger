"""Canonical XRPL binary codec, SField registry, lossless STAmount, and tx/validation signing.

Pure Python 3.12 stdlib + ``harness.crypto``. Never uses Python ``float`` for STAmount.
"""

from __future__ import annotations

import copy
import re
import struct
from dataclasses import dataclass
from decimal import Decimal, Context, InvalidOperation, ROUND_HALF_EVEN
from enum import IntEnum
from typing import Any

from .crypto import (
    HashPrefix,
    KeyType,
    Keypair,
    decode_account_id,
    encode_account_id,
    secp256k1_sign_digest_high_s,
    sha512_half,
    sha512_half_prefixed,
    verify_prefixed,
)


class STType(IntEnum):
    UINT16 = 1
    UINT32 = 2
    UINT64 = 3
    HASH128 = 4
    HASH256 = 5
    AMOUNT = 6
    VL = 7
    ACCOUNT = 8
    NUMBER = 9
    INT32 = 10
    INT64 = 11
    OBJECT = 14
    ARRAY = 15
    UINT8 = 16
    HASH160 = 17
    PATHSET = 18
    VECTOR256 = 19
    ISSUE = 24
    CURRENCY = 26


OBJECT_END_MARKER = 0xE1
ARRAY_END_MARKER = 0xF1


@dataclass(frozen=True)
class SField:
    name: str
    type_code: int
    field_code: int
    is_signing: bool = True

    @property
    def sort_key(self) -> int:
        return (self.type_code << 16) | self.field_code


_SFIELD_DEFS: tuple[SField, ...] = (
    # UINT8 (16)
    SField("CloseResolution", STType.UINT8, 1),
    SField("Method", STType.UINT8, 2),
    SField("TransactionResult", STType.UINT8, 3),
    SField("Scale", STType.UINT8, 4),
    SField("AssetScale", STType.UINT8, 5),
    SField("TickSize", STType.UINT8, 16),
    # UINT16 (1)
    SField("LedgerEntryType", STType.UINT16, 1),
    SField("TransactionType", STType.UINT16, 2),
    SField("SignerWeight", STType.UINT16, 3),
    SField("TransferFee", STType.UINT16, 4),
    SField("TradingFee", STType.UINT16, 5),
    SField("DiscountedFee", STType.UINT16, 6),
    # UINT32 (2)
    SField("NetworkID", STType.UINT32, 1),
    SField("Flags", STType.UINT32, 2),
    SField("SourceTag", STType.UINT32, 3),
    SField("Sequence", STType.UINT32, 4),
    SField("PreviousTxnLgrSeq", STType.UINT32, 5),
    SField("LedgerSequence", STType.UINT32, 6),
    SField("CloseTime", STType.UINT32, 7),
    SField("ParentCloseTime", STType.UINT32, 8),
    SField("SigningTime", STType.UINT32, 9),
    SField("Expiration", STType.UINT32, 10),
    SField("TransferRate", STType.UINT32, 11),
    SField("WalletSize", STType.UINT32, 12),
    SField("OwnerCount", STType.UINT32, 13),
    SField("DestinationTag", STType.UINT32, 14),
    SField("LastUpdateTime", STType.UINT32, 15),
    SField("HighQualityIn", STType.UINT32, 16),
    SField("HighQualityOut", STType.UINT32, 17),
    SField("LowQualityIn", STType.UINT32, 18),
    SField("LowQualityOut", STType.UINT32, 19),
    SField("QualityIn", STType.UINT32, 20),
    SField("QualityOut", STType.UINT32, 21),
    SField("StampEscrow", STType.UINT32, 22),
    SField("BondAmount", STType.UINT32, 23),
    SField("LoadFee", STType.UINT32, 24),
    SField("OfferSequence", STType.UINT32, 25),
    SField("FirstLedgerSequence", STType.UINT32, 26),
    SField("LastLedgerSequence", STType.UINT32, 27),
    SField("TransactionIndex", STType.UINT32, 28),
    SField("OperationLimit", STType.UINT32, 29),
    SField("ReferenceFeeUnits", STType.UINT32, 30),
    SField("ReserveBase", STType.UINT32, 31),
    SField("ReserveIncrement", STType.UINT32, 32),
    SField("SetFlag", STType.UINT32, 33),
    SField("ClearFlag", STType.UINT32, 34),
    SField("SignerQuorum", STType.UINT32, 35),
    SField("CancelAfter", STType.UINT32, 36),
    SField("FinishAfter", STType.UINT32, 37),
    SField("SignerListID", STType.UINT32, 38),
    SField("SettleDelay", STType.UINT32, 39),
    SField("TicketCount", STType.UINT32, 40),
    SField("TicketSequence", STType.UINT32, 41),
    SField("GasLimit", STType.UINT32, 81),
    SField("BytecodeSizeLimit", STType.UINT32, 82),
    SField("GasPrice", STType.UINT32, 83),
    SField("Gas", STType.UINT32, 84),
    # UINT64 (3)
    SField("IndexNext", STType.UINT64, 1),
    SField("IndexPrevious", STType.UINT64, 2),
    SField("BookNode", STType.UINT64, 3),
    SField("OwnerNode", STType.UINT64, 4),
    SField("BaseFee", STType.UINT64, 5),
    SField("ExchangeRate", STType.UINT64, 6),
    SField("LowNode", STType.UINT64, 7),
    SField("HighNode", STType.UINT64, 8),
    SField("DestinationNode", STType.UINT64, 9),
    SField("Cookie", STType.UINT64, 10),
    SField("ServerVersion", STType.UINT64, 11),
    # HASH128 (4)
    SField("EmailHash", STType.HASH128, 1),
    # HASH160 (17)
    SField("TakerPaysCurrency", STType.HASH160, 1),
    SField("TakerPaysIssuer", STType.HASH160, 2),
    SField("TakerGetsCurrency", STType.HASH160, 3),
    SField("TakerGetsIssuer", STType.HASH160, 4),
    # HASH256 (5)
    SField("LedgerHash", STType.HASH256, 1),
    SField("ParentHash", STType.HASH256, 2),
    SField("TransactionHash", STType.HASH256, 3),
    SField("AccountHash", STType.HASH256, 4),
    SField("PreviousTxnID", STType.HASH256, 5),
    SField("LedgerIndex", STType.HASH256, 6),
    SField("WalletLocator", STType.HASH256, 7),
    SField("RootIndex", STType.HASH256, 8),
    SField("AccountTxnID", STType.HASH256, 9),
    SField("BookDirectory", STType.HASH256, 16),
    SField("InvoiceID", STType.HASH256, 17),
    SField("Nickname", STType.HASH256, 18),
    SField("Amendment", STType.HASH256, 19),
    SField("Digest", STType.HASH256, 21),
    SField("Channel", STType.HASH256, 22),
    SField("ConsensusHash", STType.HASH256, 23),
    SField("CheckID", STType.HASH256, 24),
    SField("ValidatedHash", STType.HASH256, 25),
    SField("PreviousPageMin", STType.HASH256, 26),
    SField("NextPageMin", STType.HASH256, 27),
    SField("DomainID", STType.HASH256, 34),
    # AMOUNT (6)
    SField("Amount", STType.AMOUNT, 1),
    SField("Balance", STType.AMOUNT, 2),
    SField("LimitAmount", STType.AMOUNT, 3),
    SField("TakerPays", STType.AMOUNT, 4),
    SField("TakerGets", STType.AMOUNT, 5),
    SField("LowLimit", STType.AMOUNT, 6),
    SField("HighLimit", STType.AMOUNT, 7),
    SField("Fee", STType.AMOUNT, 8),
    SField("SendMax", STType.AMOUNT, 9),
    SField("DeliverMin", STType.AMOUNT, 10),
    SField("MinimumOffer", STType.AMOUNT, 16),
    SField("RippleEscrow", STType.AMOUNT, 17),
    SField("DeliveredAmount", STType.AMOUNT, 18),
    SField("BaseFeeDrops", STType.AMOUNT, 22),
    SField("ReserveBaseDrops", STType.AMOUNT, 23),
    SField("ReserveIncrementDrops", STType.AMOUNT, 24),
    # VL (7)
    SField("PublicKey", STType.VL, 1),
    SField("MessageKey", STType.VL, 2),
    SField("SigningPubKey", STType.VL, 3),
    SField("TxnSignature", STType.VL, 4, is_signing=False),
    SField("URI", STType.VL, 5),
    SField("Signature", STType.VL, 6, is_signing=False),
    SField("Domain", STType.VL, 7),
    SField("FundCode", STType.VL, 8),
    SField("RemoveCode", STType.VL, 9),
    SField("ExpireCode", STType.VL, 10),
    SField("CreateCode", STType.VL, 11),
    SField("MemoType", STType.VL, 12),
    SField("MemoData", STType.VL, 13),
    SField("MemoFormat", STType.VL, 14),
    SField("Fulfillment", STType.VL, 16),
    SField("Condition", STType.VL, 17),
    SField("MasterSignature", STType.VL, 18, is_signing=False),
    SField("UNLModifyValidator", STType.VL, 19),
    SField("ValidatorToDisable", STType.VL, 20),
    SField("ValidatorToReEnable", STType.VL, 21),
    SField("Data", STType.VL, 27),
    SField("Bytecode", STType.VL, 47),
    # ACCOUNT (8)
    SField("Account", STType.ACCOUNT, 1),
    SField("Owner", STType.ACCOUNT, 2),
    SField("Destination", STType.ACCOUNT, 3),
    SField("Issuer", STType.ACCOUNT, 4),
    SField("Authorize", STType.ACCOUNT, 5),
    SField("Unauthorize", STType.ACCOUNT, 6),
    SField("RegularKey", STType.ACCOUNT, 8),
    SField("NFTokenMinter", STType.ACCOUNT, 9),
    SField("Delegate", STType.ACCOUNT, 12),
    SField("Sponsor", STType.ACCOUNT, 27),
    # OBJECT (14)
    SField("TransactionMetaData", STType.OBJECT, 2),
    SField("CreatedNode", STType.OBJECT, 3),
    SField("DeletedNode", STType.OBJECT, 4),
    SField("ModifiedNode", STType.OBJECT, 5),
    SField("PreviousFields", STType.OBJECT, 6),
    SField("FinalFields", STType.OBJECT, 7),
    SField("NewFields", STType.OBJECT, 8),
    SField("TemplateEntry", STType.OBJECT, 9),
    SField("Memo", STType.OBJECT, 10),
    SField("SignerEntry", STType.OBJECT, 11),
    SField("Signer", STType.OBJECT, 16),
    SField("Majority", STType.OBJECT, 18),
    SField("DisabledValidator", STType.OBJECT, 19),
    SField("CounterpartySignature", STType.OBJECT, 37, is_signing=False),
    SField("SponsorSignature", STType.OBJECT, 38, is_signing=False),
    # ARRAY (15)
    SField("Signers", STType.ARRAY, 3, is_signing=False),
    SField("SignerEntries", STType.ARRAY, 4),
    SField("Template", STType.ARRAY, 5),
    SField("Necessary", STType.ARRAY, 6),
    SField("Sufficient", STType.ARRAY, 7),
    SField("AffectedNodes", STType.ARRAY, 8),
    SField("Memos", STType.ARRAY, 9),
    SField("Majorities", STType.ARRAY, 16),
    SField("DisabledValidators", STType.ARRAY, 17),
    SField("BatchSigners", STType.ARRAY, 31, is_signing=False),
    # PATHSET (18)
    SField("Paths", STType.PATHSET, 1),
    # VECTOR256 (19)
    SField("Indexes", STType.VECTOR256, 1),
    SField("Hashes", STType.VECTOR256, 2),
    SField("Amendments", STType.VECTOR256, 3),
    SField("CredentialIDs", STType.VECTOR256, 5),
)

SFIELD_BY_NAME: dict[str, SField] = {sf.name: sf for sf in _SFIELD_DEFS}
SFIELD_BY_ID: dict[tuple[int, int], SField] = {
    (sf.type_code, sf.field_code): sf for sf in _SFIELD_DEFS
}

# Non-binary JSON convenience fields ignored during serialization
_NON_BINARY_FIELDS: frozenset[str] = frozenset({"hash", "index", "validated", "meta", "metaData"})

TX_TYPE_CODES: dict[str, int] = {
    "Payment": 0,
    "EscrowCreate": 1,
    "EscrowFinish": 2,
    "AccountSet": 3,
    "EscrowCancel": 4,
    "SetRegularKey": 5,
    "OfferCreate": 7,
    "OfferCancel": 8,
    "TicketCreate": 10,
    "SignerListSet": 12,
    "CheckCreate": 16,
    "CheckCash": 17,
    "CheckCancel": 18,
    "DepositPreauth": 19,
    "TrustSet": 20,
    "AccountDelete": 21,
}
TX_TYPE_NAMES: dict[int, str] = {v: k for k, v in TX_TYPE_CODES.items()}

LEDGER_ENTRY_TYPES: dict[str, int] = {
    "AccountRoot": 0x0061,
    "Amendments": 0x0066,
    "Check": 0x0043,
    "DirectoryNode": 0x0064,
    "DepositPreauth": 0x0070,
    "Escrow": 0x0075,
    "FeeSettings": 0x0073,
    "LedgerHashes": 0x0068,
    "NegativeUNL": 0x004E,
    "Offer": 0x006F,
    "PayChannel": 0x0078,
    "RippleState": 0x0072,
    "SignerList": 0x0053,
    "Ticket": 0x0054,
}
LEDGER_ENTRY_NAMES: dict[int, str] = {v: k for k, v in LEDGER_ENTRY_TYPES.items()}

TER_CODES: dict[str, int] = {
    "tesSUCCESS": 0,
    "tecCLAIM": 100,
    "tecPATH_PARTIAL": 101,
    "tecUNFUNDED_ADD": 102,
    "tecUNFUNDED_OFFER": 103,
    "tecUNFUNDED_PAYMENT": 104,
    "tecFAILED_PROCESSING": 105,
    "tecDIR_FULL": 121,
    "tecINSUF_RESERVE_LINE": 122,
    "tecINSUF_RESERVE_OFFER": 123,
    "tecNO_DST": 124,
    "tecNO_DST_INSUF_XRP": 125,
    "tecNO_LINE_INSUF_RESERVE": 126,
    "tecNO_LINE_REDUNDANT": 127,
    "tecPATH_DRY": 128,
    "tecUNFUNDED": 129,
    "tecNO_ALTERNATIVE_KEY": 130,
    "tecNO_REGULAR_KEY": 131,
    "tecOWNERS": 132,
    "tecNO_ISSUER": 133,
    "tecNO_AUTH": 134,
    "tecNO_LINE": 135,
    "tecINSUFF_FEE": 136,
    "tecFROZEN": 137,
    "tecNO_TARGET": 138,
    "tecNO_PERMISSION": 139,
    "tecNO_ENTRY": 140,
    "tecINSUFFICIENT_RESERVE": 141,
    "tecNEED_MASTER_KEY": 142,
    "tecDST_TAG_NEEDED": 143,
    "tecINTERNAL": 144,
    "tecOVERSIZE": 145,
    "tecCRYPTOCONDITION_ERROR": 146,
    "tecINVARIANT_FAILED": 147,
    "tecEXPIRED": 148,
    "tecDUPLICATE": 149,
    "tecKILLED": 150,
}
TER_NAMES: dict[int, str] = {v: k for k, v in TER_CODES.items()}

# Transaction & account flags
TF_FULLY_CANONICAL_SIG = 0x80000000
# Payment
TF_NO_RIPPLE_DIRECT = 0x00010000
TF_PARTIAL_PAYMENT = 0x00020000
TF_LIMIT_QUALITY = 0x00040000
# OfferCreate
TF_PASSIVE = 0x00010000
TF_IMMEDIATE_OR_CANCEL = 0x00020000
TF_FILL_OR_KILL = 0x00040000
TF_SELL = 0x00080000
# TrustSet
TF_SETF_AUTH = 0x00010000
TF_SET_NO_RIPPLE = 0x00020000
TF_CLEAR_NO_RIPPLE = 0x00040000
TF_SET_FREEZE = 0x00100000
TF_CLEAR_FREEZE = 0x00200000
# AccountSet Flags & asf* codes
TF_REQUIRE_DEST_TAG = 0x00010000
TF_OPTIONAL_DEST_TAG = 0x00020000
TF_REQUIRE_AUTH = 0x00040000
TF_OPTIONAL_AUTH = 0x00080000
TF_DISALLOW_XRP = 0x00100000
TF_ALLOW_XRP = 0x00200000

ASF_REQUIRE_DEST = 1
ASF_REQUIRE_AUTH = 2
ASF_DISALLOW_XRP = 3
ASF_DISABLE_MASTER = 4
ASF_ACCOUNT_TXN_ID = 5
ASF_NO_FREEZE = 6
ASF_GLOBAL_FREEZE = 7
ASF_DEFAULT_RIPPLE = 8
ASF_DEPOSIT_AUTH = 9

# AccountRoot ledger flags
LSF_REQUIRE_DEST_TAG = 0x00020000
LSF_REQUIRE_AUTH = 0x00040000
LSF_DISALLOW_XRP = 0x00080000
LSF_DISABLE_MASTER = 0x00100000
LSF_NO_FREEZE = 0x00200000
LSF_GLOBAL_FREEZE = 0x00400000
LSF_DEFAULT_RIPPLE = 0x00800000
LSF_DEPOSIT_AUTH = 0x01000000

# Validation flags
VF_FULL_VALIDATION = 0x00000001
VF_FULLY_CANONICAL_SIG = 0x80000000


# ---------------------------------------------------------------------------
# Field ID Header & VL Prefix Codecs
# ---------------------------------------------------------------------------

def encode_field_id(type_code: int, field_code: int) -> bytes:
    """Encode 1, 2, or 3 byte canonical XRPL field ID header."""
    if not (1 <= type_code < 256 and 1 <= field_code < 256):
        raise ValueError(f"Field ID out of range: ({type_code}, {field_code})")
    if type_code < 16 and field_code < 16:
        return bytes([(type_code << 4) | field_code])
    if type_code < 16 and field_code >= 16:
        return bytes([type_code << 4, field_code])
    if type_code >= 16 and field_code < 16:
        return bytes([field_code, type_code])
    return bytes([0x00, type_code, field_code])


def decode_field_id(buf: bytes, offset: int) -> tuple[int, int, int]:
    """Decode XRPL field ID header at offset -> (type_code, field_code, new_offset)."""
    if offset >= len(buf):
        raise ValueError("Unexpected EOF reading field ID")
    b0 = buf[offset]
    t = b0 >> 4
    f = b0 & 0x0F
    pos = offset + 1
    if t == 0:
        if pos >= len(buf):
            raise ValueError("Unexpected EOF reading extended type_code")
        t = buf[pos]
        pos += 1
    if f == 0:
        if pos >= len(buf):
            raise ValueError("Unexpected EOF reading extended field_code")
        f = buf[pos]
        pos += 1
    return t, f, pos


def encode_vl_length(length: int) -> bytes:
    """Encode 1, 2, or 3 byte XRPL variable-length prefix (0..=918744)."""
    if length < 0 or length > 918744:
        raise ValueError(f"VL length out of canonical range [0, 918744]: {length}")
    if length <= 192:
        return bytes([length])
    if length <= 12480:
        off = length - 193
        return bytes([193 + (off >> 8), off & 0xFF])
    off = length - 12481
    return bytes([241 + (off >> 16), (off >> 8) & 0xFF, off & 0xFF])


def decode_vl_length(buf: bytes, offset: int) -> tuple[int, int]:
    """Decode XRPL VL prefix at offset -> (length, new_offset)."""
    if offset >= len(buf):
        raise ValueError("Unexpected EOF reading VL length")
    b0 = buf[offset]
    if b0 <= 192:
        return b0, offset + 1
    if b0 <= 240:
        if offset + 1 >= len(buf):
            raise ValueError("Unexpected EOF reading 2-byte VL length")
        b1 = buf[offset + 1]
        return 193 + ((b0 - 193) * 256) + b1, offset + 2
    if b0 <= 254:
        if offset + 2 >= len(buf):
            raise ValueError("Unexpected EOF reading 3-byte VL length")
        b1, b2 = buf[offset + 1], buf[offset + 2]
        length = 12481 + ((b0 - 241) * 65536) + (b1 * 256) + b2
        if length > 918744:
            raise ValueError(f"VL length exceeds 918744: {length}")
        return length, offset + 3
    raise ValueError("Invalid VL length prefix byte 255")


encode_vl = encode_vl_length
decode_vl = decode_vl_length


# ---------------------------------------------------------------------------
# Currency & Lossless STAmount Codec
# ---------------------------------------------------------------------------

_ISO_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789<>(){}[]|?!@#$%^&*")
_NUM_RE = re.compile(r"^([-+]?)(0|[1-9][0-9]*)(\.([0-9]+))?([eE]([+-]?)([0-9]+))?$")
_IOU_CTX = Context(prec=16, rounding=ROUND_HALF_EVEN)
MAX_XRP_DROPS = 100_000_000_000_000_000  # 10^17 drops


def encode_currency(code: str) -> bytes:
    """Encode 3-char ISO code or 40-hex custom currency into 20 bytes (rejecting XRP)."""
    if code == "XRP":
        raise ValueError("XRP cannot be encoded as an IOU currency")
    if len(code) == 3:
        if not all(ch in _ISO_CHARS for ch in code):
            raise ValueError(f"Invalid ISO currency characters in {code!r}")
        return b"\x00" * 12 + code.encode("ascii") + b"\x00" * 5
    if len(code) == 40:
        raw = bytes.fromhex(code)
        if raw == b"\x00" * 20:
            raise ValueError("Zero currency code reserved for XRP")
        return raw
    raise ValueError(f"Currency must be 3-char code or 40-char hex, got {code!r}")


def decode_currency(raw20: bytes) -> str:
    """Decode 20-byte currency into 3-char ISO string or 40-char uppercase hex."""
    if len(raw20) != 20:
        raise ValueError(f"Expected 20-byte currency, got {len(raw20)}")
    if raw20 == b"\x00" * 20:
        return "XRP"
    if raw20[:12] == b"\x00" * 12 and raw20[15:] == b"\x00" * 5:
        try:
            iso = raw20[12:15].decode("ascii")
        except UnicodeDecodeError:
            return raw20.hex().upper()
        if iso != "XRP" and all(ch in _ISO_CHARS for ch in iso):
            return iso
    return raw20.hex().upper()


def decimal_to_iou_parts(value: str | int | Decimal) -> tuple[int, int, bool]:
    """Convert decimal value losslessly (no float) into (mantissa, exp, is_negative)."""
    if isinstance(value, float):
        raise TypeError("Never pass float to STAmount; use str, int, or Decimal")
    s = str(value).strip()
    if isinstance(value, (int, str)) and not _NUM_RE.match(s):
        raise ValueError(f"Invalid numeric string for STAmount: {value!r}")
    try:
        d = Decimal(s)
    except InvalidOperation as exc:
        raise ValueError(f"Invalid Decimal for STAmount: {value!r}") from exc
    if not d.is_finite():
        raise ValueError("Non-finite STAmount is not allowed")
    if d == 0:
        return (0, 0, False)

    neg = d.is_signed()
    d_abs = _IOU_CTX.plus(abs(d))
    tup = d_abs.as_tuple()
    mant = 0
    for dig in tup.digits:
        mant = mant * 10 + dig
    exp = int(tup.exponent)
    while mant < 10**15:
        mant *= 10
        exp -= 1
    while mant >= 10**16:
        q, rem = divmod(mant, 10)
        if rem > 5 or (rem == 5 and (q & 1)):
            q += 1
        mant = q
        exp += 1
        if mant >= 10**16:
            mant //= 10
            exp += 1
    if exp < -96:
        return (0, 0, False)
    if exp > 80:
        raise OverflowError(f"IOU exponent {exp} exceeds max 80")
    return (mant, exp, neg)


def _format_iou_decimal(mant: int, exp: int, neg: bool) -> str:
    if mant == 0:
        return "0"
    d = (Decimal(-mant if neg else mant) * (Decimal(10) ** exp)).normalize()
    if d == 0:
        return "0"
    adj = d.adjusted()
    if -25 <= adj <= 15:
        txt = format(d, "f")
        if "." in txt:
            txt = txt.rstrip("0").rstrip(".")
        return txt
    return str(d)


def encode_amount(value: int | str | dict[str, Any]) -> bytes:
    """Encode XRP drops (int/str) as 8B or IOU dict {value, currency, issuer} as 48B."""
    if isinstance(value, dict):
        val_str = value["value"]
        cur20 = encode_currency(str(value["currency"]))
        iss_raw = str(value["issuer"])
        iss20 = bytes.fromhex(iss_raw) if len(iss_raw) == 40 else decode_account_id(iss_raw)
        if iss20 == b"\x00" * 20:
            raise ValueError("IOU issuer cannot be zero AccountId")
        mant, exp, neg = decimal_to_iou_parts(val_str)
        if mant == 0:
            val64 = 0x8000000000000000
        else:
            biased_exp = 97 + exp
            val64 = (1 << 63) | (0 if neg else (1 << 62)) | (biased_exp << 54) | mant
        return val64.to_bytes(8, "big") + cur20 + iss20

    if isinstance(value, bool) or isinstance(value, float):
        raise TypeError("XRP amount must be int or integer-drops str")
    if isinstance(value, str):
        if not re.fullmatch(r"-?[0-9]+", value.strip()):
            raise ValueError(f"XRP drops must be integer string, got {value!r}")
        drops = int(value.strip())
    elif isinstance(value, int):
        drops = value
    else:
        raise TypeError(f"Unsupported amount type: {type(value).__name__}")

    neg = drops < 0
    abs_drops = -drops if neg else drops
    if abs_drops > MAX_XRP_DROPS:
        raise ValueError(f"XRP drops out of range [0, {MAX_XRP_DROPS}]: {drops}")
    if neg and abs_drops == 0:
        neg = False
    pos_bit = 0 if neg else (1 << 62)
    return (pos_bit | abs_drops).to_bytes(8, "big")


def decode_amount(buf: bytes, offset: int = 0) -> tuple[str | dict[str, str], int]:
    """Decode 8B XRP or 48B IOU STAmount at offset -> (value, new_offset)."""
    if offset + 8 > len(buf):
        raise ValueError("Unexpected EOF reading STAmount header")
    val = int.from_bytes(buf[offset : offset + 8], "big")
    if (val & (1 << 63)) == 0:
        if (val & (1 << 61)) != 0:
            raise ValueError("MPT STAmount bit set where XRP/IOU expected")
        is_pos = (val & (1 << 62)) != 0
        drops = val & ~0x6000000000000000
        if not is_pos and drops == 0:
            raise ValueError("Non-canonical negative zero XRP")
        if drops > MAX_XRP_DROPS:
            raise ValueError(f"Decoded XRP drops exceeds max: {drops}")
        return (str(drops) if is_pos else str(-drops)), offset + 8

    if offset + 48 > len(buf):
        raise ValueError("Unexpected EOF reading IOU STAmount")
    cur20 = buf[offset + 8 : offset + 28]
    iss20 = buf[offset + 28 : offset + 48]
    if cur20 == b"\x00" * 20 or iss20 == b"\x00" * 20:
        raise ValueError("IOU STAmount has zero currency or issuer")
    hdr = val >> 54
    mant = val & ((1 << 54) - 1)
    if mant == 0:
        if hdr != 512:
            raise ValueError("Non-canonical zero IOU header")
        text = "0"
    else:
        neg = (hdr & 256) == 0
        exp = (hdr & 255) - 97
        if not (10**15 <= mant < 10**16) or not (-96 <= exp <= 80):
            raise ValueError(f"Non-canonical IOU mantissa/exp: mant={mant}, exp={exp}")
        text = _format_iou_decimal(mant, exp, neg)
    return (
        {
            "value": text,
            "currency": decode_currency(cur20),
            "issuer": encode_account_id(iss20),
        },
        offset + 48,
    )


encode_st_amount = encode_amount
decode_st_amount = decode_amount


# ---------------------------------------------------------------------------
# STObject / STArray / STPathSet / STVector256 Serialization
# ---------------------------------------------------------------------------

def _parse_hex_or_bytes(val: bytes | str, expected_len: int | None = None) -> bytes:
    if isinstance(val, bytes):
        raw = val
    elif isinstance(val, str):
        raw = bytes.fromhex(val)
    else:
        raise TypeError(f"Expected bytes or hex str, got {type(val).__name__}")
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"Expected {expected_len} bytes, got {len(raw)}")
    return raw


def _parse_account_bytes(val: bytes | str) -> bytes:
    if val == "" or val == b"":
        return b""
    if isinstance(val, bytes):
        if len(val) != 20:
            raise ValueError(f"Expected 20-byte AccountId, got {len(val)}")
        return val
    if len(val) == 40:
        try:
            return bytes.fromhex(val)
        except ValueError:
            pass
    return decode_account_id(val)


def _encode_pathset(paths: list[list[dict[str, str]]]) -> bytes:
    out = bytearray()
    for idx, path in enumerate(paths):
        if idx > 0:
            out.append(0xFF)
        for step in path:
            ptype = 0
            body = bytearray()
            if "account" in step:
                ptype |= 0x01
                body.extend(_parse_account_bytes(step["account"]))
            if "currency" in step:
                ptype |= 0x10
                cur = step["currency"]
                body.extend(b"\x00" * 20 if cur == "XRP" else encode_currency(cur))
            if "issuer" in step:
                ptype |= 0x20
                body.extend(_parse_account_bytes(step["issuer"]))
            if ptype == 0:
                raise ValueError("Empty STPathSet step")
            out.append(ptype)
            out.extend(body)
    out.append(0x00)
    return bytes(out)


def _decode_pathset(buf: bytes, offset: int) -> tuple[list[list[dict[str, str]]], int]:
    paths: list[list[dict[str, str]]] = []
    cur_path: list[dict[str, str]] = []
    pos = offset
    while True:
        if pos >= len(buf):
            raise ValueError("Unexpected EOF in STPathSet")
        marker = buf[pos]
        pos += 1
        if marker == 0x00:
            if cur_path or paths:
                paths.append(cur_path)
            return paths, pos
        if marker == 0xFF:
            paths.append(cur_path)
            cur_path = []
            continue
        step: dict[str, str] = {}
        if marker & 0x01:
            if pos + 20 > len(buf):
                raise ValueError("Unexpected EOF in PathSet account")
            step["account"] = encode_account_id(buf[pos : pos + 20])
            pos += 20
        if marker & 0x10:
            if pos + 20 > len(buf):
                raise ValueError("Unexpected EOF in PathSet currency")
            step["currency"] = decode_currency(buf[pos : pos + 20])
            pos += 20
        if marker & 0x20:
            if pos + 20 > len(buf):
                raise ValueError("Unexpected EOF in PathSet issuer")
            step["issuer"] = encode_account_id(buf[pos : pos + 20])
            pos += 20
        cur_path.append(step)


@dataclass(frozen=True)
class RawFieldBytes:
    """Escape hatch allowing negative tests to inject raw unvalidated field value bytes."""

    raw: bytes


def encode_raw_iou_amount(val64: int, cur20: bytes, iss20: bytes) -> bytes:
    """Encode raw 48-byte IOU STAmount without canonical mantissa/currency/issuer validation."""
    if not (0 <= val64 < (1 << 64)):
        raise ValueError(f"val64 out of u64 range: {val64}")
    if len(cur20) != 20 or len(iss20) != 20:
        raise ValueError("cur20 and iss20 must each be 20 bytes")
    return val64.to_bytes(8, "big") + cur20 + iss20


def _encode_field_value(sf: SField, val: Any, *, for_signing: bool) -> bytes:
    if isinstance(val, RawFieldBytes):
        return val.raw
    tc = sf.type_code
    if tc == STType.UINT8:
        if isinstance(val, str) and sf.name == "TransactionResult":
            val = TER_CODES[val]
        return int(val).to_bytes(1, "big")
    if tc == STType.UINT16:
        if isinstance(val, str):
            if sf.name == "TransactionType":
                val = TX_TYPE_CODES[val]
            elif sf.name == "LedgerEntryType":
                val = LEDGER_ENTRY_TYPES[val]
            else:
                val = int(val)
        return int(val).to_bytes(2, "big")
    if tc == STType.UINT32:
        return int(val).to_bytes(4, "big")
    if tc == STType.UINT64:
        if isinstance(val, str):
            v = int(val, 16) if not val.isdigit() else int(val)
        else:
            v = int(val)
        return v.to_bytes(8, "big")
    if tc == STType.INT32:
        return int(val).to_bytes(4, "big", signed=True)
    if tc == STType.INT64:
        return int(val).to_bytes(8, "big", signed=True)
    if tc == STType.HASH128:
        return _parse_hex_or_bytes(val, 16)
    if tc == STType.HASH160:
        return _parse_hex_or_bytes(val, 20)
    if tc == STType.HASH256:
        return _parse_hex_or_bytes(val, 32)
    if tc == STType.AMOUNT:
        return encode_amount(val)
    if tc == STType.VL:
        raw = _parse_hex_or_bytes(val)
        return encode_vl_length(len(raw)) + raw
    if tc == STType.ACCOUNT:
        acct = _parse_account_bytes(val)
        if len(acct) == 0:
            return b"\x00"
        return b"\x14" + acct
    if tc == STType.OBJECT:
        if not isinstance(val, dict):
            raise TypeError(f"Expected dict for STObject {sf.name}")
        return serialize_stobject(val, for_signing=for_signing, is_root=False) + bytes([OBJECT_END_MARKER])
    if tc == STType.ARRAY:
        if not isinstance(val, list):
            raise TypeError(f"Expected list for STArray {sf.name}")
        out = bytearray()
        for item in val:
            if not isinstance(item, dict) or len(item) != 1:
                raise ValueError(f"STArray element in {sf.name} must be 1-key dict")
            elem_name, inner = next(iter(item.items()))
            elem_sf = SFIELD_BY_NAME[elem_name]
            if elem_sf.type_code != STType.OBJECT:
                raise ValueError(f"STArray wrapper field {elem_name} is not STObject")
            out.extend(encode_field_id(elem_sf.type_code, elem_sf.field_code))
            out.extend(serialize_stobject(inner, for_signing=for_signing, is_root=False))
            out.append(OBJECT_END_MARKER)
        out.append(ARRAY_END_MARKER)
        return bytes(out)
    if tc == STType.PATHSET:
        return _encode_pathset(val)
    if tc == STType.VECTOR256:
        raw = b"".join(_parse_hex_or_bytes(item, 32) for item in val)
        return encode_vl_length(len(raw)) + raw
    raise ValueError(f"Unsupported STType {tc} for field {sf.name}")


def serialize_stobject(
    obj: dict[str, Any],
    *,
    for_signing: bool = False,
    is_root: bool = True,
) -> bytes:
    """Serialize an XRPL STObject dict into canonical binary bytes."""
    entries: list[tuple[SField, Any]] = []
    for key, value in obj.items():
        if key in _NON_BINARY_FIELDS:
            continue
        if key not in SFIELD_BY_NAME:
            raise KeyError(f"Unknown XRPL SField: {key!r}")
        sf = SFIELD_BY_NAME[key]
        if for_signing and not sf.is_signing:
            continue
        entries.append((sf, value))

    entries.sort(key=lambda pair: pair[0].sort_key)

    out = bytearray()
    for sf, value in entries:
        out.extend(encode_field_id(sf.type_code, sf.field_code))
        out.extend(_encode_field_value(sf, value, for_signing=for_signing))
    return bytes(out)


def _decode_stobject_at(
    buf: bytes,
    offset: int,
    *,
    is_root: bool,
    require_canonical_order: bool,
) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    pos = offset
    prev_sort_key = -1

    while pos < len(buf):
        if not is_root and buf[pos] == OBJECT_END_MARKER:
            return result, pos + 1
        t, f, pos = decode_field_id(buf, pos)
        if t == STType.OBJECT and f == 1:
            if is_root:
                raise ValueError("Unexpected ObjectEndMarker (0xE1) at root STObject")
            return result, pos
        sf = SFIELD_BY_ID.get((t, f))
        if sf is None:
            raise KeyError(f"Unknown SField ID ({t}, {f})")
        if require_canonical_order:
            if sf.sort_key <= prev_sort_key:
                raise ValueError(f"Non-canonical or duplicate field order at {sf.name}")
            prev_sort_key = sf.sort_key

        if t == STType.UINT8:
            if pos + 1 > len(buf):
                raise ValueError("Unexpected EOF reading UINT8")
            val: Any = buf[pos]
            pos += 1
            if sf.name == "TransactionResult":
                val = TER_NAMES.get(val, val)
        elif t == STType.UINT16:
            if pos + 2 > len(buf):
                raise ValueError("Unexpected EOF reading UINT16")
            raw_u16 = int.from_bytes(buf[pos : pos + 2], "big")
            pos += 2
            if sf.name == "TransactionType":
                val = TX_TYPE_NAMES.get(raw_u16, raw_u16)
            elif sf.name == "LedgerEntryType":
                val = LEDGER_ENTRY_NAMES.get(raw_u16, raw_u16)
            else:
                val = raw_u16
        elif t == STType.UINT32:
            if pos + 4 > len(buf):
                raise ValueError("Unexpected EOF reading UINT32")
            val = int.from_bytes(buf[pos : pos + 4], "big")
            pos += 4
        elif t == STType.UINT64:
            if pos + 8 > len(buf):
                raise ValueError("Unexpected EOF reading UINT64")
            val = int.from_bytes(buf[pos : pos + 8], "big")
            pos += 8
        elif t == STType.INT32:
            if pos + 4 > len(buf):
                raise ValueError("Unexpected EOF reading INT32")
            val = int.from_bytes(buf[pos : pos + 4], "big", signed=True)
            pos += 4
        elif t == STType.INT64:
            if pos + 8 > len(buf):
                raise ValueError("Unexpected EOF reading INT64")
            val = int.from_bytes(buf[pos : pos + 8], "big", signed=True)
            pos += 8
        elif t == STType.HASH128:
            if pos + 16 > len(buf):
                raise ValueError("Unexpected EOF reading HASH128")
            val = buf[pos : pos + 16].hex().upper()
            pos += 16
        elif t == STType.HASH160:
            if pos + 20 > len(buf):
                raise ValueError("Unexpected EOF reading HASH160")
            val = buf[pos : pos + 20].hex().upper()
            pos += 20
        elif t == STType.HASH256:
            if pos + 32 > len(buf):
                raise ValueError("Unexpected EOF reading HASH256")
            val = buf[pos : pos + 32].hex().upper()
            pos += 32
        elif t == STType.AMOUNT:
            val, pos = decode_amount(buf, pos)
        elif t == STType.VL:
            vlen, pos = decode_vl_length(buf, pos)
            if pos + vlen > len(buf):
                raise ValueError("Unexpected EOF reading VL payload")
            val = buf[pos : pos + vlen].hex().upper()
            pos += vlen
        elif t == STType.ACCOUNT:
            vlen, pos = decode_vl_length(buf, pos)
            if vlen == 0:
                val = ""
            elif vlen == 20:
                if pos + 20 > len(buf):
                    raise ValueError("Unexpected EOF reading Account")
                val = encode_account_id(buf[pos : pos + 20])
                pos += 20
            else:
                raise ValueError(f"Invalid Account VL length: {vlen}")
        elif t == STType.OBJECT:
            val, pos = _decode_stobject_at(
                buf, pos, is_root=False, require_canonical_order=require_canonical_order
            )
        elif t == STType.ARRAY:
            arr: list[dict[str, Any]] = []
            while True:
                if pos >= len(buf):
                    raise ValueError("Unexpected EOF in STArray")
                if buf[pos] == ARRAY_END_MARKER:
                    pos += 1
                    break
                et, ef, pos = decode_field_id(buf, pos)
                if et == STType.ARRAY and ef == 1:
                    break
                elem_sf = SFIELD_BY_ID.get((et, ef))
                if elem_sf is None or elem_sf.type_code != STType.OBJECT:
                    raise ValueError(f"Invalid STArray element field ({et}, {ef})")
                inner, pos = _decode_stobject_at(
                    buf, pos, is_root=False, require_canonical_order=require_canonical_order
                )
                arr.append({elem_sf.name: inner})
            val = arr
        elif t == STType.PATHSET:
            val, pos = _decode_pathset(buf, pos)
        elif t == STType.VECTOR256:
            vlen, pos = decode_vl_length(buf, pos)
            if vlen % 32 != 0 or pos + vlen > len(buf):
                raise ValueError("Invalid VECTOR256 length")
            val = [buf[pos + i : pos + i + 32].hex().upper() for i in range(0, vlen, 32)]
            pos += vlen
        else:
            raise ValueError(f"Unsupported STType {t}")

        result[sf.name] = val

    if not is_root:
        raise ValueError("Missing ObjectEndMarker (0xE1) in nested STObject")
    return result, pos


def serialize_tx(tx_dict: dict[str, Any]) -> bytes:
    """Serialize a complete transaction or STObject dict."""
    return serialize_stobject(tx_dict, for_signing=False, is_root=True)


def serialize_for_signing(obj_dict: dict[str, Any]) -> bytes:
    """Serialize an STObject omitting non-signing fields."""
    return serialize_stobject(obj_dict, for_signing=True, is_root=True)


def deserialize_stobject(
    buf: bytes, *, require_canonical_order: bool = True
) -> dict[str, Any]:
    """Deserialize binary STObject bytes back into a Python dict."""
    obj, pos = _decode_stobject_at(
        buf, 0, is_root=True, require_canonical_order=require_canonical_order
    )
    if pos != len(buf):
        raise ValueError(f"Trailing bytes after root STObject: {len(buf) - pos}")
    return obj


# Explorer 2 §0 aliases
serialize = serialize_tx
deserialize = deserialize_stobject


def tx_hash(tx_blob: bytes) -> bytes:
    """Compute canonical 32-byte TransactionID = sha512_half(TXN\\0 || tx_blob)."""
    return sha512_half_prefixed(HashPrefix.TRANSACTION_ID, tx_blob)


def sign_tx_single(
    tx_dict: dict[str, Any],
    keypair: Keypair,
    *,
    add_canonical_flag: bool = True,
) -> tuple[dict[str, Any], bytes, bytes]:
    """Single-sign tx_dict with keypair -> (signed_dict, raw_blob, txid_bytes)."""
    tx = copy.deepcopy(tx_dict)
    tx.pop("TxnSignature", None)
    tx.pop("Signers", None)
    if add_canonical_flag:
        tx["Flags"] = int(tx.get("Flags", 0)) | TF_FULLY_CANONICAL_SIG
    tx["SigningPubKey"] = keypair.public_key.hex().upper()
    signing_bytes = serialize_for_signing(tx)
    sig = keypair.sign_prefixed(HashPrefix.TX_SIGN, signing_bytes)
    tx["TxnSignature"] = sig.hex().upper()
    blob = serialize_tx(tx)
    return tx, blob, tx_hash(blob)


def sign_tx_single_high_s(
    tx_dict: dict[str, Any],
    keypair: Keypair,
    *,
    add_canonical_flag: bool = True,
) -> tuple[dict[str, Any], bytes, bytes]:
    """Single-sign tx_dict with a non-canonical high-S secp256k1 signature."""
    if keypair.key_type != KeyType.SECP256K1:
        raise ValueError("sign_tx_single_high_s requires a secp256k1 keypair")
    tx = copy.deepcopy(tx_dict)
    tx.pop("TxnSignature", None)
    tx.pop("Signers", None)
    if add_canonical_flag:
        tx["Flags"] = int(tx.get("Flags", 0)) | TF_FULLY_CANONICAL_SIG
    tx["SigningPubKey"] = keypair.public_key.hex().upper()
    signing_bytes = serialize_for_signing(tx)
    digest = sha512_half_prefixed(HashPrefix.TX_SIGN, signing_bytes)
    sig = secp256k1_sign_digest_high_s(keypair.secret_key, digest)
    tx["TxnSignature"] = sig.hex().upper()
    blob = serialize_tx(tx)
    return tx, blob, tx_hash(blob)


def sign_tx_multisign(
    tx_dict: dict[str, Any],
    signers: list[tuple[str, Keypair]],
    *,
    add_canonical_flag: bool = True,
    allow_duplicates: bool = False,
) -> tuple[dict[str, Any], bytes, bytes]:
    """Multi-sign tx_dict using SMT\\0 and ascending AccountId-sorted Signers."""
    tx = copy.deepcopy(tx_dict)
    tx.pop("TxnSignature", None)
    tx.pop("Signers", None)
    if add_canonical_flag:
        tx["Flags"] = int(tx.get("Flags", 0)) | TF_FULLY_CANONICAL_SIG
    tx["SigningPubKey"] = ""

    base_signing_bytes = serialize_for_signing(tx)
    built: list[tuple[bytes, dict[str, Any]]] = []
    seen: set[bytes] = set()
    for signer_addr, kp in signers:
        acct20 = _parse_account_bytes(signer_addr)
        if not allow_duplicates and acct20 in seen:
            raise ValueError("Duplicate signer account in multisign")
        seen.add(acct20)
        sig = kp.sign_prefixed(HashPrefix.TX_MULTI_SIGN, base_signing_bytes + acct20)
        built.append(
            (
                acct20,
                {
                    "Signer": {
                        "Account": encode_account_id(acct20),
                        "SigningPubKey": kp.public_key.hex().upper(),
                        "TxnSignature": sig.hex().upper(),
                    }
                },
            )
        )

    built.sort(key=lambda pair: pair[0])
    tx["Signers"] = [entry for _, entry in built]
    blob = serialize_tx(tx)
    return tx, blob, tx_hash(blob)


sign_tx = sign_tx_single
multisign_tx = sign_tx_multisign


# ---------------------------------------------------------------------------
# Consensus Proposal & STValidation Codecs
# ---------------------------------------------------------------------------

_PROPOSAL_BODY_STRUCT = struct.Struct(">II32s32s")


def proposal_signing_bytes(
    propose_seq: int,
    close_time: int,
    prev_ledger: bytes,
    position_hash: bytes,
) -> bytes:
    """Return PRP\\0 || propose_seq || close_time || prev_ledger || position_hash."""
    if len(prev_ledger) != 32 or len(position_hash) != 32:
        raise ValueError("prev_ledger and position_hash must be 32 bytes")
    return bytes(HashPrefix.PROPOSAL) + _PROPOSAL_BODY_STRUCT.pack(
        propose_seq, close_time, prev_ledger, position_hash
    )


def proposal_signing_hash(
    propose_seq: int,
    close_time: int,
    prev_ledger: bytes,
    position_hash: bytes,
) -> bytes:
    """Return sha512_half of proposal signing bytes."""
    return sha512_half(
        proposal_signing_bytes(propose_seq, close_time, prev_ledger, position_hash)
    )


def encode_proposal(
    propose_seq: int,
    close_time: int,
    prev_ledger: bytes,
    position_hash: bytes,
    keypair: Keypair,
) -> dict[str, Any]:
    """Build and sign an XRPL consensus proposal dict."""
    if len(prev_ledger) != 32 or len(position_hash) != 32:
        raise ValueError("prev_ledger and position_hash must be 32 bytes")
    body = _PROPOSAL_BODY_STRUCT.pack(propose_seq, close_time, prev_ledger, position_hash)
    sig = keypair.sign_prefixed(HashPrefix.PROPOSAL, body)
    return {
        "propose_seq": propose_seq,
        "close_time": close_time,
        "previousledger": prev_ledger.hex().upper(),
        "currentTxHash": position_hash.hex().upper(),
        "nodePubKey": keypair.public_key.hex().upper(),
        "signature": sig.hex().upper(),
    }


def encode_validation(
    val_dict: dict[str, Any], keypair: Keypair | None = None
) -> bytes:
    """Serialize (and optionally VAL\\0-sign) an STValidation STObject."""
    val = copy.deepcopy(val_dict)
    if keypair is not None:
        val.pop("Signature", None)
        val["SigningPubKey"] = keypair.public_key.hex().upper()
        if "Flags" not in val:
            val["Flags"] = VF_FULL_VALIDATION | VF_FULLY_CANONICAL_SIG
        signing_bytes = serialize_for_signing(val)
        sig = keypair.sign_prefixed(HashPrefix.VALIDATION, signing_bytes)
        val["Signature"] = sig.hex().upper()
    return serialize_stobject(val, for_signing=False, is_root=True)


def decode_validation(blob: bytes) -> dict[str, Any]:
    """Deserialize an STValidation binary blob into a dict."""
    return deserialize_stobject(blob, require_canonical_order=True)


def verify_validation(blob: bytes, require_fully_canonical: bool = True) -> bool:
    """Deserialize STValidation and verify Signature over VAL\\0 || signing_bytes."""
    try:
        val = decode_validation(blob)
        pk_hex = val.get("SigningPubKey")
        sig_hex = val.get("Signature")
        if not pk_hex or not sig_hex:
            return False
        pk = bytes.fromhex(pk_hex)
        sig = bytes.fromhex(sig_hex)
        signing_bytes = serialize_for_signing(val)
        return verify_prefixed(
            pk,
            HashPrefix.VALIDATION,
            signing_bytes,
            sig,
            require_fully_canonical=require_fully_canonical,
        )
    except (ValueError, KeyError, TypeError):
        return False
