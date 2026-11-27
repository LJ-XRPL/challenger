# Spec 07: `xrpl-tx-engine` (`crates/xrpl-tx-engine`)

## Objective
Implement the XRPL deterministic ledger execution engine (`OpenView` / `ApplyView`), canonical `Keylet` derivation, `TER` transaction result codes, invariant checks, and core transaction processors (`Transactor`s) so the validator can apply consensus transaction sets and produce bit-exact `AccountHash` and `TransactionHash` roots.

## Reference C++ `rippled` Files
- `include/xrpl/protocol/Indexes.h` & `src/libxrpl/protocol/Indexes.cpp`
- `include/xrpl/protocol/TER.h`
- `src/xrpld/app/tx/detail/Transactor.cpp`
- `src/xrpld/app/tx/detail/Payment.cpp`, `SetAccount.cpp`, `SetTrust.cpp`, `CreateOffer.cpp`, `CancelOffer.cpp`, `Escrow.cpp`

## Requirements
1. **Canonical `Keylet` Index Derivation (`Indexes.cpp`)**:
   - Every ledger state entry (`SLE`) has a 32-byte SHAMap key derived via `sha512_half`:
     - `Keylet::account(account_id: &[u8; 20])`: `sha512_half([0x00, b'a'] || account_id)` (2 + 20 = 22 bytes)
     - `Keylet::ripple_state(acc1: &[u8; 20], acc2: &[u8; 20], currency: &[u8; 20])`: `sha512_half([0x00, b'r'] || low_acc || high_acc || currency)` (sorted so `low_acc < high_acc`)
     - `Keylet::offer(account_id: &[u8; 20], seq: u32)`: `sha512_half([0x00, b'o'] || account_id || seq_be_u32)`
     - `Keylet::owner_dir(account_id: &[u8; 20])`: `sha512_half([0x00, b'O'] || account_id)`
     - `Keylet::escrow(account_id: &[u8; 20], seq: u32)`: `sha512_half([0x00, b'u'] || account_id || seq_be_u32)`
     - `Keylet::paychan(src: &[u8; 20], dst: &[u8; 20], seq: u32)`: `sha512_half([0x00, b'x'] || src || dst || seq_be_u32)`
     - `Keylet::check(account_id: &[u8; 20], seq: u32)`: `sha512_half([0x00, b'C'] || account_id || seq_be_u32)`
     - `Keylet::ticket(account_id: &[u8; 20], seq: u32)`: `sha512_half([0x00, b'T'] || account_id || seq_be_u32)`
     - `Keylet::signers(account_id: &[u8; 20])`: `sha512_half([0x00, b'S'] || account_id || [0, 0, 0, 0])`
     - `Keylet::amendments()`: `sha512_half([0x00, b'f'])`
     - `Keylet::fees()`: `sha512_half([0x00, b'e'])`
     - `Keylet::skip_list()`: `sha512_half([0x00, b's'])`
2. **`TER` Result Codes**:
   - `tesSUCCESS = 0`
   - `tecCLAIM = 100`, `tecPATH_PARTIAL = 101`, `tecUNFUNDED_ADD = 102`, `tecUNFUNDED_OFFER = 103`, `tecUNFUNDED_PAYMENT = 104`, `tecFAILED_PROCESSING = 105`, `tecDIR_FULL = 121`, `tecINSUF_RESERVE_LINE = 122`, `tecINSUF_RESERVE_OFFER = 123`, `tecNO_DST = 124`, `tecNO_DST_INSUF_XRP = 125`, `tecNO_LINE_INSUF_RESERVE = 126`, `tecNO_LINE_REDUNDANT = 127`, `tecPATH_DRY = 128`, `tecUNFUNDED = 129`, `tecNO_ALTERNATIVE_KEY = 130`, `tecNO_REGULAR_KEY = 131`, `tecOVERSIZE = 132`, `tecCRYPTOCONDITION_ERROR = 133`, `tecBAD_DOMAIN = 134`, `tecNO_AUTH = 135`, `tecNO_ENTRY = 136`, `tecINSUFF_FEE = 137`, `tecINTERNAL = 138`, `tecNO_PERMISSION = 139`, `tecNO_TARGET = 140`, `tecTOO_SOON = 141`
   - `tefFAILURE = -199`, `tefALREADY = -198`, `tefBAD_AUTH = -196`, `tefBAD_LEDGER = -195`, `tefCREATED = -194`, `tefEXCEPTION = -193`, `tefINTERNAL = -192`, `tefNO_AUTH_REQUIRED = -191`, `tefPAST_SEQ = -190`, `tefWRONG_PRIOR = -189`, `tefMASTER_DISABLED = -188`, `tefMAX_LEDGER = -187`
   - `terRETRY = -99`, `terFUNDS_SPENT = -98`, `terINSUF_FEE_B = -97`, `terNO_ACCOUNT = -96`, `terNO_AUTH = -95`, `terNO_LINE = -94`, `terOWNERS = -93`, `terPRE_SEQ = -92`, `terLAST = -91`, `terNO_RIPPLE = -90`
   - `temMALFORMED = -299`, `temBAD_AMOUNT = -298`, `temBAD_CURRENCY = -297`, `temBAD_EXPIRATION = -296`, `temBAD_FEE = -295`, `temBAD_ISSUER = -294`, `temBAD_LIMIT = -293`, `temBAD_OFFER = -292`, `temBAD_PATH = -291`, `temBAD_PATH_LOOP = -290`, `temBAD_SEND_XRP_LIMIT = -289`, `temBAD_SEND_XRP_MAX = -288`, `temBAD_SEND_XRP_NO_DIRECT = -287`, `temBAD_SEND_XRP_PARTIAL = -286`, `temBAD_SEND_XRP_PATHS = -285`, `temBAD_SEQUENCE = -284`, `temBAD_SIGNATURE = -283`, `temBAD_SRC_ACCOUNT = -282`, `temBAD_TRANSFER_RATE = -281`, `temDST_IS_SRC = -280`, `temDST_NEEDED = -279`, `temINVALID = -278`, `temINVALID_FLAG = -277`, `temREDUNDANT = -276`, `temRIPPLE_EMPTY = -275`, `temDISABLED = -274`
3. **Transactor Pipeline (`preflight` -> `preclaim` -> `apply` -> `Invariants`)**:
   - Verify signature (Single / RegularKey / MultiSign), check `LastLedgerSequence`, check `Sequence` (or `TicketSequence`), deduct XRP `Fee` from sender balance (burned from `LedgerHeader.drops`), enforce base + owner reserve (`ReserveBase` + `OwnerCount * ReserveIncrement`).
   - On `tec*` codes: fee is still claimed and sequence advances, but state mutations roll back!
   - On `tesSUCCESS`: commit state changes into the `SHAMap` state tree, generate `TransactionMetaData` (`TransactionResult`, `TransactionIndex`, `AffectedNodes`), and insert into the `SHAMap` `TransactionWithMeta` (`SND\0`) tree.
   - Core Transactors:
     - `Payment` (`ttPAYMENT = 0`): XRP-to-XRP (including new account creation >= reserve) and IOU-to-IOU trustline balance transfer (with issuer transfer rate & limit checks).
     - `EscrowCreate` (`1`), `EscrowFinish` (`2`), `AccountSet` (`3`), `EscrowCancel` (`4`), `SetRegularKey` (`5`), `OfferCreate` (`7`, including orderbook crossing against existing offers!), `OfferCancel` (`8`), `TicketCreate` (`10`), `SignerListSet` (`12`), `TrustSet` (`20`).
   - **EnforceInvariants**: Verify total XRP drops strictly decreased by exactly `tx.fee`, no XRP trustlines created, and account root entries not illegally deleted.
