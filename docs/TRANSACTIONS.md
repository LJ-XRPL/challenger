# Transaction types

`xrpl_tx_engine::tx::transactor_for` is the dispatch table. It maps `xrpl_codec::TransactionType` to a `&'static dyn Transactor`. The match has **72** arms that return `Some`. Every other variant, including codec types that are not listed below, hits `_ => None`. `TransactionEngine::apply` then returns `TemDisabled` without running the pipeline. An unrecognized `u16` never reaches `transactor_for`; `TransactionType::from_u16` fails and apply returns `TemUnknown`.

The nine types added after the table below was written are wired and are not in that table: `VaultCreate`, `VaultSet`, `VaultDelete`, `VaultDeposit`, `LoanBrokerSet`, `SponsorshipSet`, `ConfidentialMPTMergeInbox`, `ConfidentialMPTMirrorUpdate`, `ConfidentialMPTHolderKeyUpdate`. Where this table and `docs/STATUS.md` disagree, STATUS.md wins.

Gating below is only what the transactor's `check_extra_features` or `preflight` actually returns. A dash means this crate does not reject the type for a missing amendment. Behavioral amendments (fee math, flag masks, keylet field fixes) are not listed unless they return `TemDisabled` or `TemInvalidFlag`.

Amendment names are the `feature_ids` constants in `crates/xrpl-tx-engine/src/amendments.rs` (`sha512Half` of the ASCII name).

## Payments

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| Payment | 0 | `src/tx/payment.rs` | `CREDENTIALS` if `CredentialIDs` is set; `PERMISSIONED_DEX` if `DomainID` is set; `SPONSOR` if `tfSponsorCreatedAccount` is set | Send XRP, IOU, or MPT, including paths through `flow`. |

## DEX

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| OfferCreate | 7 | `src/tx/offer.rs` | `PERMISSIONED_DEX` if `DomainID` is set; `MP_TOKENS_V2` if either amount is an MPT | Place an offer and cross the book. |
| OfferCancel | 8 | `src/tx/offer.rs` | — | Cancel an offer by sequence. |
| TrustSet | 20 | `src/tx/trust_set.rs` | `DEEP_FREEZE` for deep-freeze flags (`TemInvalidFlag` if those flags are set while the amendment is off; not `TemDisabled`) | Create or adjust a trust line, including freeze flags. |

## Escrow

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| EscrowCreate | 1 | `src/tx/escrow.rs` | — | Lock XRP until a time or a PREIMAGE-SHA-256 condition. |
| EscrowFinish | 2 | `src/tx/escrow.rs` | — | Release an escrow; fulfillment length increases the base fee. |
| EscrowCancel | 4 | `src/tx/escrow.rs` | — | Cancel an expired escrow. |

`FIX_INCLUDE_KEYLET_FIELDS` and `FIX_CLEANUP3_5_0` change escrow checks. They are not type gates. There is no `ESCROW` or `TOKEN_ESCROW` `TemDisabled` check in this module.

## Checks

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| CheckCreate | 16 | `src/tx/check.rs` | `MP_TOKENS_V2` if `SendMax` is an MPT | Create a check. |
| CheckCash | 17 | `src/tx/check.rs` | `MP_TOKENS_V2` if `Amount` or `DeliverMin` is an MPT | Cash a check, delivering through `flow`. |
| CheckCancel | 18 | `src/tx/check.rs` | — | Cancel a check. |

## Payment channels

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| PaymentChannelCreate | 13 | `src/tx/paychan.rs` | — | Open a payment channel. `SPONSOR` changes destination handling; it is not a `TemDisabled` gate on create. |
| PaymentChannelFund | 14 | `src/tx/paychan.rs` | — | Add XRP to a channel. |
| PaymentChannelClaim | 15 | `src/tx/paychan.rs` | `CREDENTIALS` if `CredentialIDs` is set | Claim or close a channel. The claim signature is checked in preclaim/apply. |

## NFT

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| NFTokenMint | 25 | `src/tx/nftoken.rs` | `NF_TOKEN_MINT_OFFER` if the mint carries offer fields | Mint an NFToken into a page, optionally with a sell offer. |
| NFTokenBurn | 26 | `src/tx/nftoken.rs` | — | Burn an NFToken and update minted/burned counts. |
| NFTokenCreateOffer | 27 | `src/tx/nftoken.rs` | — | Create a buy or sell offer for an NFToken. |
| NFTokenCancelOffer | 28 | `src/tx/nftoken.rs` | — | Cancel an NFToken offer. |
| NFTokenAcceptOffer | 29 | `src/tx/nftoken.rs` | — | Accept a buy and/or sell offer, including brokered mode. |
| NFTokenModify | 61 | `src/tx/nftoken.rs` | `DYNAMIC_NFT` | Change an NFToken URI. |

`NON_FUNGIBLE_TOKENS_V1_1` is not consulted as a type gate for mint, burn, or the offer types. Trust-line and page-link amendments (`FIX_ENFORCE_NF_TOKEN_TRUSTLINE`, `FIX_ENFORCE_NF_TOKEN_TRUSTLINE_V2`, `FIX_NF_TOKEN_PAGE_LINKS`, `FIX_REMOVE_NF_TOKEN_AUTO_TRUST_LINE`, `DEEP_FREEZE`) change accept/mint behavior; they are not the `TemDisabled` gate.

## AMM

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| AMMCreate | 35 | `src/tx/amm.rs` | `AMM`; also `MP_TOKENS_V2` if an asset is an MPT | Create a pool and its LP token. |
| AMMDeposit | 36 | `src/tx/amm.rs` | `AMM`; also `MP_TOKENS_V2` if an asset is an MPT | Deposit into a pool. |
| AMMWithdraw | 37 | `src/tx/amm.rs` | `AMM`; also `MP_TOKENS_V2` if an asset is an MPT | Withdraw from a pool. |
| AMMVote | 38 | `src/tx/amm.rs` | `AMM`; also `MP_TOKENS_V2` if an asset is an MPT | Vote on the pool trading fee. |
| AMMBid | 39 | `src/tx/amm.rs` | `AMM`; also `MP_TOKENS_V2` if an asset is an MPT | Bid for the auction slot. |
| AMMDelete | 40 | `src/tx/amm.rs` | `AMM`; also `MP_TOKENS_V2` if an asset is an MPT | Delete an empty pool. |
| AMMClawback | 31 | `src/tx/amm.rs` | `AMM` and `AMM_CLAWBACK`; also `MP_TOKENS_V2` if an asset is an MPT | Claw back an asset held by a pool. |

Pool math is in `src/tx/amm_math.rs`. `FIX_AM_MV1_3` and the `FIX_CLEANUP3_*` amendments change rounding; they are not the type gate.

## MPT

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| MPTokenIssuanceCreate | 54 | `src/tx/mptoken.rs` | `MP_TOKENS_V1`. `DOMAIN_ID` also requires `PERMISSIONED_DOMAINS` and `SINGLE_ASSET_VAULT`. `ImmutableFlags` requires `DYNAMIC_MPT`. Confidential-balance flags require `CONFIDENTIAL_TRANSFER` | Create an MPT issuance. |
| MPTokenIssuanceDestroy | 55 | `src/tx/mptoken.rs` | `MP_TOKENS_V1` | Destroy an issuance with no outstanding balance. |
| MPTokenIssuanceSet | 56 | `src/tx/mptoken.rs` | `MP_TOKENS_V1`. Mutating fields require `DYNAMIC_MPT`. `DOMAIN_ID` also requires `PERMISSIONED_DOMAINS` and `SINGLE_ASSET_VAULT`. Confidential fields require `CONFIDENTIAL_TRANSFER` | Change issuance flags, lock, or metadata. |
| MPTokenAuthorize | 57 | `src/tx/mptoken.rs` | `MP_TOKENS_V1` | Authorize or unauthorize an MPT holder. |
| Clawback | 30 | `src/tx/clawback.rs` | `MP_TOKENS_V1` when the amount is an MPT (IOU clawback has no amendment gate in `preflight`) | Claw back an issued IOU or MPT balance. `SINGLE_ASSET_VAULT` changes vault interaction; it is not the type gate. |

## Credentials, domains, delegation

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| CredentialCreate | 58 | `src/tx/credential.rs` | `CREDENTIALS` | Create a credential. |
| CredentialAccept | 59 | `src/tx/credential.rs` | `CREDENTIALS` | Accept a credential. |
| CredentialDelete | 60 | `src/tx/credential.rs` | `CREDENTIALS` | Delete a credential. |
| PermissionedDomainSet | 62 | `src/tx/permissioned_domain.rs` | `PERMISSIONED_DOMAINS` and `CREDENTIALS` | Create or replace a permissioned domain. |
| PermissionedDomainDelete | 63 | `src/tx/permissioned_domain.rs` | `PERMISSIONED_DOMAINS` | Delete a permissioned domain. |
| DelegateSet | 64 | `src/tx/delegate.rs` | `PERMISSION_DELEGATION_V1_1` | Grant or revoke delegated permissions. |

## DID

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| DIDSet | 49 | `src/tx/did.rs` | `DID` | Set DID document fields. |
| DIDDelete | 50 | `src/tx/did.rs` | `DID` | Delete a DID. `FIX_EMPTY_DID` changes empty-document handling. |

## Oracle

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| OracleSet | 51 | `src/tx/oracle.rs` | `PRICE_ORACLE` | Create or update a price oracle. |
| OracleDelete | 52 | `src/tx/oracle.rs` | `PRICE_ORACLE` | Delete a price oracle. |

`FIX_PRICE_ORACLE_ORDER` and `FIX_INCLUDE_KEYLET_FIELDS` change ordering and keylet fields. They are not the type gate.

## Batch

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| Batch | 71 | `src/tx/batch.rs` | `BATCH_V1_1` | Outer transaction whose `RawTransactions` run in `tfAllOrNothing`, `tfOnlyOne`, `tfUntilFailure`, or independent mode. `FIX_BATCH_V1_2` requires the array wrapper field to be `RawTransaction`. |

Inner transactions are applied by `apply_inner_batch_tx` with `ApplyFlags::BATCH` and the outer hash as `parent_batch_id`. They go through `transactor_for` again.

## Account and keys

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| AccountSet | 3 | `src/tx/account_set.rs` | — | Set account flags, transfer rate, tick size, domain, message key, and email hash. `TOKEN_ESCROW` changes one flag path; it is not a type gate. |
| SetRegularKey | 5 | `src/tx/set_regular_key.rs` | — | Set or clear the regular key. |
| SignerListSet | 12 | `src/tx/signer_list_set.rs` | — | Replace the signer list. `FIX_INVALID_TX_FLAGS` tightens the flag mask. |
| TicketCreate | 10 | `src/tx/ticket_create.rs` | — | Create tickets. |
| DepositPreauth | 19 | `src/tx/deposit_preauth.rs` | `CREDENTIALS` if `AuthorizeCredentials` or `UnauthorizeCredentials` is set | Preauthorize an account, or a credential, for deposit auth. |
| AccountDelete | 21 | `src/tx/account_delete.rs` | `CREDENTIALS` if `CredentialIDs` is set | Delete an account that has been idle long enough and has an empty owner directory. |

## Pseudo-transactions

These are not user-submitted in the normal signature path. `is_pseudo_tx` is true for all three. `Change` is the `EnableAmendment` implementation (`src/tx/change.rs`). `SetFee` and `UNLModify` are in `src/tx/pseudo.rs`.

| Name | Code | Module | Gating amendment | Description |
| --- | ---: | --- | --- | --- |
| EnableAmendment | 100 | `src/tx/change.rs` | — | Record a majority or enable an amendment on the `Amendments` ledger object. Built by `build_enable_amendment_pseudo_tx`. |
| SetFee | 101 | `src/tx/pseudo.rs` | `SMART_ESCROW` if `GasLimit`, `BytecodeSizeLimit`, or `GasPrice` is present (`TemDisabled` when those fields are set and the amendment is off) | Replace the `FeeSettings` object. |
| UNLModify | 102 | `src/tx/pseudo.rs` | — | Add or remove a validator on the negative UNL. `update_negative_unl` is the flag-ledger helper used by the validator, not a fourth type code. |

`LENDING_PROTOCOL` changes the `EnableAmendment` / `UNLModify` flag mask. It does not add a transactor.

## Count

51 types are wired in `transactor_for`. That is the number of `Some(...)` arms, not the number of `TransactionType` variants in `xrpl-codec` and not the number of source files under `src/tx/`.

## Ledger invariants

`enforce_invariants` in `src/invariants.rs` runs only when `Rules` has `feature_ids::ENFORCE_INVARIANTS` enabled. Otherwise it returns the transaction result unchanged.

The `InvariantScope` comment says pass 1 runs "11 protocol invariants" plus any transaction-specific check, and pass 2 (`ProtocolOnly`, after `tecINVARIANT_FAILED` resets to the fee) runs only protocol invariants. The function body always constructs these 25 checks. A transaction may also supply `Transactor::invariant_check` (`TxInvariantCheck`); that extra check is visited only on `InvariantScope::Full`.

| # | Check | What it enforces |
| --- | --- | --- |
| 1 | `TransactionFeeCheck` | `0 <= fee_drops < kInitialXrp` and `fee_drops <= sfFee`. |
| 2 | `XRPNotCreated` | Net XRP across `AccountRoot`, `PayChannel`, `Escrow`, and `Sponsorship` equals `-fee_drops`. |
| 3 | `XRPBalanceChecks` | Every touched `AccountRoot` balance is in `[0, K_MAX_NATIVE_N]`. |
| 4 | `LedgerEntryTypesMatch` | SLE types do not change on update; created entries use a concrete type. |
| 5 | `NoXRPTrustLines` | No `RippleState` has a native XRP limit. |
| 6 | `NoDeepFreezeTrustLinesWithoutFreeze` | Deep freeze is not set without the corresponding freeze flag. |
| 7 | `NoBadOffers` | No offer has a negative side, or both sides native XRP. |
| 8 | `NoZeroEscrow` | Every escrow amount is strictly positive and in range (XRP, IOU, or MPT). |
| 9 | `AccountRootsNotDeleted` | An `AccountRoot` is deleted only by a successful account-deleting transaction. |
| 10 | `AccountRootsDeletedClean` | A deleted account has zero balance, zero owner count, no sponsorship fields, and no leftover directory or NFToken pages. |
| 11 | `ValidNewAccountRoot` | At most one `AccountRoot` is created, only on `tesSUCCESS` of an account-creating type, with canonical starting sequence and flags. |
| 12 | `ValidNFTokenPage` | Page links, sort order, token placement, and URI bounds. |
| 13 | `NFTokenCountTracking` | `MintedNFTokens` / `BurnedNFTokens` change only on mint and burn. |
| 14 | `ValidClawback` | Clawback balance invariants. |
| 15 | `ValidMPTIssuance` | Who may create or delete an issuance, and which flags are immutable. |
| 16 | `ValidMPTBalanceChanges` | `OutstandingAmount` matches holder balance and locked deltas. |
| 17 | `ValidMPTTransfer` | Transfers honor can-transfer, can-trade, freeze, and authorization. |
| 18 | `ValidPermissionedDomain` | `AcceptedCredentials` length 1..=10, unique, sorted, and only mutated by the domain set/delete types. |
| 19 | `ValidBookDirectory` | Book-directory roots match their quality; child pages point at an existing root. |
| 20 | `ValidAMM` | Pool conservation, LP-token precision, and which transactions may mutate an AMM. |
| 21 | `ValidPseudoAccounts` | Pseudo-account flags and owner-directory ownership. |
| 22 | `ObjectHasPseudoAccount` | Deleting an `Amm`, `Vault`, or `LoanBroker` also deletes its pseudo-account. |
| 23 | `TransfersNotFrozen` | IOU trust-line transfers honor global, individual, and deep freeze. |
| 24 | `NoModifiedUnmodifiableFields` | `LedgerEntryType`, `LedgerIndex`, and lending/vault immutable fields do not change. |
| 25 | `ValidAmounts` | Created or modified amounts are canonical and in range. |

A failed check logs and returns `tecINVARIANT_FAILED`.

## Adding a transactor

1. The numeric code must already exist on `xrpl_codec::TransactionType`. This crate does not own that enum. If the variant exists but is missing from `transactor_for`, apply already returns `TemDisabled`.
2. Add a unit struct in the family module under `crates/xrpl-tx-engine/src/tx/` and implement `Transactor`. The only required method is `do_apply`. Override `check_extra_features` to return `TemDisabled` when the gating amendment is off, `flags_mask` for illegal `sfFlags` bits, `preflight` for stateless field checks, `preflight_sig_validated` for checks that need a verified signature, `calculate_base_fee` when the fee is not `base_drops * (1 + signer_count)`, and `preclaim` for ledger reads that must fail before the fee is claimed.
3. Add a `Some(&YourType)` arm to `transactor_for` in `src/tx/mod.rs`, and re-export the struct from that module. The crate root re-exports the dispatch types from `lib.rs`.
4. If the type may be delegated, add it to the match in `is_delegable_tx` (`src/transactor.rs`). `has_granular_permissions` is only `TrustSet`, `AccountSet`, `Payment`, and `MPTokenIssuanceSet`. A new granular permission is a new constant in that match, not just a type arm.
5. If the type has a post-condition the 25 checks do not cover, implement `TxInvariantCheck` and return it from `invariant_check`. It runs only on `InvariantScope::Full`, and only when `ENFORCE_INVARIANTS` is enabled.
6. Batch inner transactions call `transactor_for` again. If the new type must not appear inside a `Batch`, reject `ApplyFlags::BATCH` or a `Some` `parent_batch_id` in preflight.
7. Add a test under `crates/xrpl-tx-engine/tests/` that signs a transaction, applies it to an `OpenView`, and checks both the `TER` and the resulting SLE. The existing files group types by family; either extend one or add a new integration test. Do not treat a green local test as mainnet parity.

The sketch below is not a real type. `check_extra_features` and `do_apply` are the real trait methods.

```rust,ignore
impl Transactor for ExampleSet {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::EXAMPLE) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        // mutate ctx.view, return TesSuccess or a tec*
        Ok(TER::TesSuccess)
    }
}
```

Wire the unit struct next to the other arms:

```rust,ignore
TransactionType::ExampleSet => Some(&ExampleSet),
```
