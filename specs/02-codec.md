# Spec 02: `xrpl-codec` (`crates/xrpl-codec`)

## Objective
Implement the canonical XRPL binary serialization format (`STObject`, `STArray`, `STAmount`, integer and hash fields) bit-for-bit identical to `rippled`'s `Serializer` and `STAmount`.

## Reference C++ `rippled` Files
- `include/xrpl/protocol/SField.h` & `src/libxrpl/protocol/SField.cpp`
- `include/xrpl/protocol/STAmount.h` & `src/libxrpl/protocol/STAmount.cpp`
- `include/xrpl/protocol/Serializer.h`

## Requirements
1. **Field ID Header Encoding**:
   - Ordered canonically by `(type_code, field_code)`.
   - `type_code < 16 && field_code < 16`: 1 byte `(type_code << 4) | field_code`
   - `type_code >= 16 && field_code < 16`: 2 bytes `[field_code, type_code]`
   - `type_code < 16 && field_code >= 16`: 2 bytes `[type_code << 4, field_code]`
   - `type_code >= 16 && field_code >= 16`: 3 bytes `[0x00, type_code, field_code]`
2. **Standard Type Codes**:
   - `STI_UINT16 = 1` (2 bytes BE: e.g. `LedgerEntryType=1`, `TransactionType=2`, `SignerWeight=3`)
   - `STI_UINT32 = 2` (4 bytes BE: e.g. `Flags=2`, `SourceTag=3`, `Sequence=4`, `PreviousTxnLgrSeq=5`, `LedgerSequence=6`, `CloseTime=7`, `ParentCloseTime=8`, `SigningTime=9`, `Expiration=10`, `TransferRate=11`, `WalletSize=12`, `OwnerCount=13`, `DestinationTag=14`, `HighQualityIn=16`, `HighQualityOut=17`, `LowQualityIn=18`, `LowQualityOut=19`, `QualityIn=20`, `QualityOut=21`, `StampEscrow=22`, `BondAmount=23`, `LoadFee=24`, `OfferSequence=25`, `FirstLedgerSequence=26`, `LastLedgerSequence=27`, `TransactionIndex=28`, `OperationLimit=29`, `ReferenceFeeUnits=30`, `ReserveBase=31`, `ReserveIncrement=32`, `SetFlag=33`, `ClearFlag=34`, `SignerQuorum=35`, `CancelAfter=36`, `FinishAfter=37`, `TicketCount=40`)
   - `STI_UINT64 = 3` (8 bytes BE: e.g. `IndexNext=1`, `IndexPrevious=2`, `BookNode=3`, `OwnerNode=4`, `BaseFee=5`, `ExchangeRate=6`, `LowNode=7`, `HighNode=8`, `DestinationNode=9`, `Cookie=10`, `ServerVersion=11`)
   - `STI_HASH128 = 4` (16 bytes)
   - `STI_HASH256 = 5` (32 bytes: `LedgerHash=1`, `ParentHash=2`, `TransactionHash=3`, `AccountHash=4`, `PreviousTxnID=5`, `LedgerIndex=6`, `WalletLocator=7`, `RootIndex=8`, `AccountTxnID=9`, `BookDirectory=16`, `InvoiceID=17`, `Nickname=18`, `Amendment=19`, `Digest=21`, `Channel=22`, `ConsensusHash=23`, `CheckID=24`, `ValidatedHash=25`)
   - `STI_AMOUNT = 6` (`Amount=1`, `Balance=2`, `LimitAmount=3`, `TakerPays=4`, `TakerGets=5`, `LowLimit=6`, `HighLimit=7`, `Fee=8`, `SendMax=9`, `DeliverMin=10`, `MinimumOffer=16`, `RippleEscrow=17`, `DeliveredAmount=18`)
   - `STI_VL = 7` (Variable-Length prefixed blob: `PublicKey=1`, `MessageKey=2`, `SigningPubKey=3`, `TxnSignature=4`, `Signature=6`, `Domain=7`, `FundCode=8`, `RemoveCode=9`, `ExpireCode=10`, `CreateCode=11`, `MemoType=12`, `MemoData=13`, `MemoFormat=14`, `Fulfillment=16`, `Condition=17`, `MasterSignature=18`)
   - `STI_ACCOUNT = 8` (VL-prefixed 20-byte AccountID: `Account=1`, `Owner=2`, `Destination=3`, `Issuer=4`, `Authorize=5`, `Unauthorize=6`, `RegularKey=8`)
   - `STI_OBJECT = 14` (Terminated by `0xE1`, e.g., `TransactionMetaData=2`, `CreatedNode=3`, `DeletedNode=4`, `ModifiedNode=5`, `PreviousFields=6`, `FinalFields=7`, `NewFields=8`, `TemplateEntry=9`, `Memo=10`, `SignerEntry=11`, `Signer=16`, `Majority=18`)
   - `STI_ARRAY = 15` (Terminated by `0xF1`, e.g., `Signers=3`, `SignerEntries=4`, `Template=5`, `Necessary=6`, `Sufficient=7`, `AffectedNodes=8`, `Memos=9`, `Majorities=16`)
   - `STI_UINT8 = 16` (1 byte: `CloseResolution=1`, `Method=2`, `TransactionResult=3`, `TickSize=16`)
   - `STI_HASH160 = 17` (20 bytes)
   - `STI_PATHSET = 18`
   - `STI_VECTOR256 = 19` (VL-prefixed array of 32-byte hashes: `Indexes=1`, `Hashes=2`, `Amendments=3`)
3. **Variable-Length (VL) Prefix Encoding**:
   - `len <= 192`: 1 byte `[len]`
   - `193 <= len <= 12480`: 2 bytes `193 + ((len - 193) >> 8)`, `(len - 193) & 0xFF`
   - `12481 <= len <= 918744`: 3 bytes `241 + ((len - 12481) >> 16)`, `((len - 12481) >> 8) & 0xFF`, `(len - 12481) & 0xFF`
4. **`STAmount` Encoding & Arithmetic**:
   - **XRP (8 bytes)**: Bit 63 = `0` (not IOU), Bit 62 = `1` (positive) or `0` (negative/zero), Bits 0..61 = 62-bit unsigned drops (`0` to `10^17`). E.g. positive 1,000,000 drops = `0x40000000000F4240`.
   - **IOU (48 bytes)**:
     - 8-byte value: Bit 63 = `1` (IOU), Bit 62 = sign (`1` positive, `0` negative; zero IOU is `0x8000000000000000`), Bits 54..61 = 8-bit biased exponent (`97 + exponent`, where exponent is in `[-96, 80]`), Bits 0..53 = 54-bit normalized mantissa in `[10^15, 10^16 - 1]`.
     - 20-byte Currency code (standard 3-char ASCII at bytes `12..15` with all other bytes `0`, e.g., `"USD"` -> `[0..0, b'U', b'S', b'D', 0..0]`).
     - 20-byte Issuer `AccountId`.
   - Include canonical IOU arithmetic (`add`, `sub`, `mul`, `div`) with `STAmount` canonicalization (`canonicalize()` normalizing mantissa into `[10^15, 10^16 - 1]`).
5. **Signing vs Full Serialization**:
   - Support serializing an `STObject` with or without non-signing fields (`TxnSignature`, `Signature`, `Signers`).
   - Support full roundtrip (`serialize` -> `deserialize`) and deterministic signing digest calculation (`TX_SIGN`, `VALIDATION`, `PROPOSAL`).
