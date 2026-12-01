use super::*;

/// Arguments for the vault share issuance (`MPTokenIssuanceCreate::create`).
struct ShareIssuance<'a> {
    pseudo: AccountId,
    flags: u32,
    scale: u8,
    metadata: Option<&'a [u8]>,
    domain: Option<Hash256>,
    reference_holding: Option<Hash256>,
}

/// `MPTokenIssuanceCreate::create` with `priorBalance = nullopt` and `sequence = 1`.
fn create_share_issuance(
    view: &mut dyn ApplyView,
    args: &ShareIssuance<'_>,
) -> Result<Result<[u8; 24], TER>, TxEngineError> {
    if view.peek(&Keylet::account(&args.pseudo))?.is_none() {
        return Ok(Err(TER::TecInternal));
    }
    let mpt_id = Keylet::make_mpt_id(1, &args.pseudo);
    let iss_k = Keylet::mptoken_issuance(&mpt_id);
    let Some(page) = owner_dir_add(view, &args.pseudo, iss_k.key)? else {
        return Ok(Err(TER::TecDirFull));
    };
    let mut sle = STObject::new();
    sle.set_u16(
        sf::LEDGER_ENTRY_TYPE,
        LedgerEntryType::MPTokenIssuance.as_u16(),
    )?;
    sle.set_u32(sf::FLAGS, args.flags & !TF_UNIVERSAL)?;
    sle.set_account(sf::ISSUER, args.pseudo)?;
    sle.set_u64(sf::OUTSTANDING_AMOUNT, 0)?;
    sle.set_u64(sf::OWNER_NODE, page)?;
    sle.set_u32(sf::SEQUENCE, 1)?;
    // sfAssetScale is soeDEFAULT: a zero scale leaves it absent.
    if args.scale != 0 {
        sle.set_u8(sf::ASSET_SCALE, args.scale)?;
    }
    if let Some(meta) = args.metadata {
        sle.set_vl(sf::MPTOKEN_METADATA, meta.to_vec())?;
    }
    if let Some(domain) = args.domain {
        sle.set_h256(sf::DOMAIN_ID, domain)?;
    }
    if let Some(holding) = args.reference_holding {
        let Some(h) = view.read(&Keylet::unchecked(holding))? else {
            return Ok(Err(TER::TecInternal));
        };
        let ty = h
            .get_u16(&sf::LEDGER_ENTRY_TYPE)
            .and_then(LedgerEntryType::from_u16);
        if !matches!(
            ty,
            Some(LedgerEntryType::MPToken | LedgerEntryType::RippleState)
        ) {
            return Ok(Err(TER::TecInternal));
        }
        sle.set_h256(sf::REFERENCE_HOLDING, holding)?;
    }
    view.insert(iss_k.key, sle)?;
    let _ = adjust_owner_count(view, &args.pseudo, 1)?;
    Ok(Ok(mpt_id))
}

// ---------------------------------------------------------------------------
// VaultCreate (65)
// ---------------------------------------------------------------------------

/// `VaultCreate` (`ttVAULT_CREATE = 65`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultCreate;

impl Transactor for VaultCreate {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT)
            || !ctx.rules.enabled(&feature_ids::MP_TOKENS_V1)
        {
            return TER::TemDisabled;
        }
        if ctx.tx.contains(&sf::DOMAIN_ID) && !ctx.rules.enabled(&feature_ids::PERMISSIONED_DOMAINS)
        {
            return TER::TemDisabled;
        }
        if !ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_1)
            && (ctx.tx.contains(&sf::VAULT_KIND)
                || ctx.tx.contains(&sf::SUBSCRIPTION_DATE)
                || ctx.tx.contains(&sf::REDEMPTION_DATE))
        {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_VAULT_CREATE_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(asset) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };

        if !valid_data_length(ctx.tx.get_vl(&sf::DATA), K_MAX_DATA_PAYLOAD_LENGTH) {
            return TER::TemMalformed;
        }

        if let Some(policy) = ctx.tx.get_u8(&sf::WITHDRAWAL_POLICY) {
            if policy != K_VAULT_STRATEGY_FIRST_COME_FIRST_SERVE {
                return TER::TemMalformed;
            }
        }

        if let Some(domain) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            if domain.is_zero() || !ctx.tx.is_flag(TF_VAULT_PRIVATE) {
                return TER::TemMalformed;
            }
        }

        if let Some(raw) = ctx.tx.get_number(&sf::ASSETS_MAXIMUM) {
            let Ok(max) = number_from_st(raw) else {
                return TER::TemMalformed;
            };
            if max.is_negative() {
                return TER::TemMalformed;
            }
            if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_5_0) && !is_representable(asset, max) {
                return TER::TemMalformed;
            }
        }

        if let Some(meta) = ctx.tx.get_vl(&sf::MPTOKEN_METADATA) {
            if meta.is_empty() || meta.len() > K_MAX_MP_TOKEN_METADATA_LENGTH {
                return TER::TemMalformed;
            }
        }

        if let Some(scale) = ctx.tx.get_u8(&sf::SCALE) {
            if !matches!(asset, Issue::Iou { .. }) {
                return TER::TemMalformed;
            }
            let maximum = if default_vault_version(ctx.rules) == VaultVersion::FixedPrecision {
                K_FIXED_PRECISION_VAULT_MAXIMUM_IOU_SCALE
            } else {
                K_LEGACY_VAULT_MAXIMUM_IOU_SCALE
            };
            if scale > maximum {
                return TER::TemMalformed;
            }
        }

        if !is_valid_vault_kind(ctx.tx) {
            return TER::TemMalformed;
        }
        let sub = ctx.tx.get_u32(&sf::SUBSCRIPTION_DATE);
        let red = ctx.tx.get_u32(&sf::REDEMPTION_DATE);
        if tx_vault_kind(ctx.tx) == VaultKind::ClosedEnded {
            let (Some(sub), Some(red)) = (sub, red) else {
                return TER::TemMalformed;
            };
            if !is_valid_closed_ended_gap(sub, red) {
                return TER::TemMalformed;
            }
        } else if sub.is_some() || red.is_some() {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(asset) = ctx.tx.get_issue(&sf::ASSET) else {
            return TER::TemMalformed;
        };
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };

        match can_add_holding(ctx.view, &asset) {
            Ok(TER::TesSuccess) => {}
            Ok(ter) => return ter,
            Err(_) => return TER::TefInternal,
        }

        // A vault may not hold assets issued by a pseudo-account (vault shares, LP tokens).
        if let Some(issuer) = asset_issuer(&asset) {
            match is_pseudo_account_id(ctx.view, &issuer) {
                Ok(false) => {}
                Ok(true) => return TER::TecWrongAsset,
                Err(_) => return TER::TefInternal,
            }
        }

        match is_asset_frozen(ctx.view, &account, &asset) {
            Ok(false) => {}
            Ok(true) => {
                return if matches!(asset, Issue::Mpt { .. }) {
                    TER::TecLocked
                } else {
                    TER::TecFrozen
                };
            }
            Err(_) => return TER::TefInternal,
        }

        if let Some(domain) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            match read_entry(
                ctx.view,
                &Keylet::new(domain, LedgerEntryType::PermissionedDomain),
            ) {
                Ok(Some(_)) => {}
                Ok(None) => return TER::TecObjectNotFound,
                Err(_) => return TER::TefInternal,
            }
        }

        let vault_key = Keylet::vault(&account, seq_proxy_value(ctx.tx)).key;
        match pseudo_account_address(ctx.view, &vault_key) {
            Ok(Some(_)) => {}
            Ok(None) => return TER::TerAddressCollision,
            Err(_) => return TER::TefInternal,
        }

        if has_expired(ctx.view, ctx.tx.get_u32(&sf::SUBSCRIPTION_DATE))
            || has_expired(ctx.view, ctx.tx.get_u32(&sf::REDEMPTION_DATE))
        {
            return TER::TecExpired;
        }

        if let Some(raw) = ctx.tx.get_number(&sf::ASSETS_MAXIMUM) {
            if default_vault_version(ctx.view.rules()) == VaultVersion::FixedPrecision {
                let Ok(max) = number_from_st(raw) else {
                    return TER::TemMalformed;
                };
                let base = vault_base_scale(
                    &asset,
                    ctx.tx
                        .get_u8(&sf::SCALE)
                        .unwrap_or(K_VAULT_DEFAULT_IOU_SCALE),
                );
                if !is_on_vault_base_grid(asset, max, base) {
                    return TER::TecPrecisionLoss;
                }
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let account = tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let asset = tx
            .get_issue(&sf::ASSET)
            .ok_or(TxEngineError::MissingField("Asset"))?;
        let sequence = seq_proxy_value(tx);
        let fix320 = ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0);

        if ctx.view.peek(&Keylet::account(&account))?.is_none() {
            return Ok(TER::TefInternal);
        }

        // dirLink the vault into the owner's directory.
        let vault_k = Keylet::vault(&account, sequence);
        let Some(owner_node) = owner_dir_add(ctx.view, &account, vault_k.key)? else {
            return Ok(TER::TecDirFull);
        };

        // The vault and its pseudo-account: OwnerCount += 2.
        let _ = adjust_owner_count(ctx.view, &account, 2)?;
        let Some(owner) = ctx.view.peek(&Keylet::account(&account))? else {
            return Ok(TER::TefInternal);
        };
        if ctx.pre_fee_balance < account_reserve_apply(ctx.view, &owner, 0) {
            return Ok(TER::TecInsufficientReserve);
        }

        let pseudo = match create_pseudo_account(ctx.view, &vault_k.key, sf::VAULT_ID)? {
            Ok(id) => id,
            Err(ter) => return Ok(ter),
        };

        let ter = add_empty_holding(ctx.view, &pseudo, ctx.pre_fee_balance, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        let scale = match asset {
            Issue::Iou { .. } => tx.get_u8(&sf::SCALE).unwrap_or(K_VAULT_DEFAULT_IOU_SCALE),
            Issue::Xrp | Issue::Mpt { .. } => 0,
        };

        let mut mpt_flags = 0u32;
        if !tx.is_flag(TF_VAULT_SHARE_NON_TRANSFERABLE) {
            mpt_flags |= LSF_MPT_CAN_ESCROW | LSF_MPT_CAN_TRADE | LSF_MPT_CAN_TRANSFER;
        }
        if tx.is_flag(TF_VAULT_PRIVATE) {
            mpt_flags |= LSF_MPT_REQUIRE_AUTH;
        }

        // Post-fixCleanup3_2_0 the share points at the pseudo-account's holding.
        let reference_holding = if fix320 {
            match asset {
                Issue::Xrp => None,
                Issue::Mpt { mpt_id } => {
                    Some(Keylet::mptoken(&Keylet::mptoken_issuance(&mpt_id).key, &pseudo).key)
                }
                Issue::Iou { currency, issuer } => {
                    Some(Keylet::ripple_state(&pseudo, &issuer, &currency).key)
                }
            }
        } else {
            None
        };

        let share_id = match create_share_issuance(
            ctx.view,
            &ShareIssuance {
                pseudo,
                flags: mpt_flags,
                scale,
                metadata: tx.get_vl(&sf::MPTOKEN_METADATA),
                domain: tx.get_h256(&sf::DOMAIN_ID),
                reference_holding,
            },
        )? {
            Ok(id) => id,
            Err(ter) => return Ok(ter),
        };

        let mut vault = STObject::new();
        vault.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Vault.as_u16())?;
        vault.set_issue(sf::ASSET, asset)?;
        vault.set_u32(sf::FLAGS, tx.flags() & TF_VAULT_PRIVATE)?;
        vault.set_u32(sf::SEQUENCE, sequence)?;
        vault.set_u64(sf::OWNER_NODE, owner_node)?;
        vault.set_account(sf::OWNER, account)?;
        vault.set_account(sf::ACCOUNT, pseudo)?;
        // AssetsTotal / AssetsAvailable / LossUnrealized start at the soeDEFAULT zero (absent).
        if let Some(raw) = tx.get_number(&sf::ASSETS_MAXIMUM) {
            let max = number_from_st(raw)?;
            if !max.is_zero() {
                vault.set_number(sf::ASSETS_MAXIMUM, st_number(max))?;
            }
        }
        vault.set_h192(sf::SHARE_MPT_ID, Hash192(share_id))?;
        if let Some(data) = tx.get_vl(&sf::DATA) {
            vault.set_vl(sf::DATA, data.to_vec())?;
        }
        vault.set_u8(
            sf::WITHDRAWAL_POLICY,
            tx.get_u8(&sf::WITHDRAWAL_POLICY)
                .unwrap_or(K_VAULT_STRATEGY_FIRST_COME_FIRST_SERVE),
        )?;
        if scale != 0 {
            vault.set_u8(sf::SCALE, scale)?;
        }
        let version = default_vault_version(ctx.view.rules());
        // YieldUnrealized / AssetsDeployed on FixedPrecision start at zero (absent).
        if version != VaultVersion::Legacy {
            vault.set_u8(sf::LE_VERSION, version as u8)?;
            let kind = tx_vault_kind(tx);
            if kind == VaultKind::ClosedEnded {
                vault.set_u8(sf::VAULT_KIND, kind as u8)?;
                if let Some(sub) = tx.get_u32(&sf::SUBSCRIPTION_DATE) {
                    vault.set_u32(sf::SUBSCRIPTION_DATE, sub)?;
                }
                if let Some(red) = tx.get_u32(&sf::REDEMPTION_DATE) {
                    vault.set_u32(sf::REDEMPTION_DATE, red)?;
                }
            }
        }
        // `associateAsset` runs last in rippled on the shared SLE; nothing in between reads
        // the vault, so rounding before the insert yields the same entry.
        let ter = associate_vault_asset(&mut vault, asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        ctx.view.insert(vault_k.key, vault)?;

        // The owner always holds a share MPToken.
        let ter = mptoken_holder_create(ctx.view, ctx.pre_fee_balance, &share_id, &account)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        // A private vault authorizes its owner.
        if tx.is_flag(TF_VAULT_PRIVATE) {
            let ter = mptoken_issuer_authorize(ctx.view, &share_id, &pseudo, &account)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }

        Ok(TER::TesSuccess)
    }
}

// ---------------------------------------------------------------------------
// VaultSet (66)
// ---------------------------------------------------------------------------

/// `VaultSet` (`ttVAULT_SET = 66`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultSet;

impl VaultSet {
    fn preclaim_inner(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
        let vault_id = ctx
            .tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(vault) = read_entry(ctx.view, &vault_keylet(vault_id))? else {
            return Ok(TER::TecNoEntry);
        };

        if ctx.tx.get_account(&sf::ACCOUNT) != vault.get_account(&sf::OWNER) {
            return Ok(TER::TecNoPermission);
        }

        let asset = vault_asset(&vault)?;
        let assets_max = match ctx.tx.get_number(&sf::ASSETS_MAXIMUM) {
            Some(raw) => Some(number_from_st(raw)?),
            None => None,
        };
        if let Some(max) = assets_max {
            if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0)
                && !is_representable(asset, max)
            {
                return Ok(TER::TecPrecisionLoss);
            }
        }

        let share_id = vault
            .get_h192(&sf::SHARE_MPT_ID)
            .ok_or(TxEngineError::MissingField("ShareMPTID"))?;
        let Some(issuance) = read_entry(ctx.view, &Keylet::mptoken_issuance(&share_id.0))? else {
            return Ok(TER::TefInternal);
        };

        if let Some(domain) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            if !vault.is_flag(LSF_VAULT_PRIVATE) {
                return Ok(TER::TecNoPermission);
            }
            if !domain.is_zero() && read_entry(ctx.view, &domain_keylet(domain))?.is_none() {
                return Ok(TER::TecObjectNotFound);
            }
            if !issuance.is_flag(LSF_MPT_REQUIRE_AUTH) {
                return Ok(TER::TefInternal);
            }
        }

        if let Some(max) = assets_max {
            if ctx
                .view
                .rules()
                .enabled(&feature_ids::LENDING_PROTOCOL_V1_2)
            {
                let ter = check_assets_maximum(&vault, max)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
        }

        Ok(TER::TesSuccess)
    }
}

impl Transactor for VaultSet {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT) {
            return TER::TemDisabled;
        }
        if ctx.tx.contains(&sf::DOMAIN_ID) && !ctx.rules.enabled(&feature_ids::PERMISSIONED_DOMAINS)
        {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        match ctx.tx.get_h256(&sf::VAULT_ID) {
            Some(id) if !id.is_zero() => {}
            _ => return TER::TemMalformed,
        }

        if let Some(data) = ctx.tx.get_vl(&sf::DATA) {
            if data.is_empty() || data.len() > K_MAX_DATA_PAYLOAD_LENGTH {
                return TER::TemMalformed;
            }
        }

        if let Some(raw) = ctx.tx.get_number(&sf::ASSETS_MAXIMUM) {
            match number_from_st(raw) {
                Ok(max) if !max.is_negative() => {}
                _ => return TER::TemMalformed,
            }
        }

        if !ctx.tx.contains(&sf::DOMAIN_ID)
            && !ctx.tx.contains(&sf::ASSETS_MAXIMUM)
            && !ctx.tx.contains(&sf::DATA)
        {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        Self::preclaim_inner(ctx).unwrap_or(TER::TefInternal)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let vault_id = tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let vault_k = vault_keylet(vault_id);
        let Some(mut vault) = ctx.view.peek(&vault_k)? else {
            return Ok(TER::TefInternal);
        };
        let asset = vault_asset(&vault)?;

        let share_id = vault
            .get_h192(&sf::SHARE_MPT_ID)
            .ok_or(TxEngineError::MissingField("ShareMPTID"))?;
        let iss_k = Keylet::mptoken_issuance(&share_id.0);
        let Some(mut issuance) = ctx.view.peek(&iss_k)? else {
            return Ok(TER::TefInternal);
        };

        if let Some(data) = tx.get_vl(&sf::DATA) {
            vault.set_vl(sf::DATA, data.to_vec())?;
        }
        if let Some(raw) = tx.get_number(&sf::ASSETS_MAXIMUM) {
            let max = number_from_st(raw)?;
            if !max.is_zero() && WideTotal::from_st(raw)?.lt(assets_total(&vault)?) {
                return Ok(TER::TecLimitExceeded);
            }
            // sfAssetsMaximum is soeDEFAULT: assigning zero makes it absent.
            if max.is_zero() {
                vault.remove(&sf::ASSETS_MAXIMUM);
            } else {
                vault.set_number(sf::ASSETS_MAXIMUM, st_number(max))?;
            }
        }

        if let Some(domain) = tx.get_h256(&sf::DOMAIN_ID) {
            if !domain.is_zero() {
                issuance.set_h256(sf::DOMAIN_ID, domain)?;
            } else if issuance.contains(&sf::DOMAIN_ID) {
                issuance.remove(&sf::DOMAIN_ID);
            }
            ctx.view.update(iss_k.key, issuance)?;
        }

        // rippled updates the vault even when only the issuance's DomainID changes, then
        // rounds its Number fields to the asset on the same SLE.
        let ter = associate_vault_asset(&mut vault, asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        ctx.view.update(vault_k.key, vault)?;

        Ok(TER::TesSuccess)
    }
}

// ---------------------------------------------------------------------------
// VaultDelete (67)
// ---------------------------------------------------------------------------

/// `VaultDelete` (`ttVAULT_DELETE = 67`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct VaultDelete;

impl VaultDelete {
    fn preclaim_inner(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
        let vault_id = ctx
            .tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(vault) = read_entry(ctx.view, &vault_keylet(vault_id))? else {
            return Ok(TER::TecNoEntry);
        };
        if vault.get_account(&sf::OWNER) != ctx.tx.get_account(&sf::ACCOUNT) {
            return Ok(TER::TecNoPermission);
        }
        if !vault_number(&vault, &sf::ASSETS_AVAILABLE)?.is_zero() {
            return Ok(TER::TecHasObligations);
        }
        if !assets_total(&vault)?.is_zero() {
            return Ok(TER::TecHasObligations);
        }
        let share_id = vault
            .get_h192(&sf::SHARE_MPT_ID)
            .ok_or(TxEngineError::MissingField("ShareMPTID"))?;
        let Some(issuance) = read_entry(ctx.view, &Keylet::mptoken_issuance(&share_id.0))? else {
            return Ok(TER::TecObjectNotFound);
        };
        if issuance.get_account(&sf::ISSUER) != vault.get_account(&sf::ACCOUNT) {
            return Ok(TER::TecNoPermission);
        }
        if issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0) != 0 {
            return Ok(TER::TecHasObligations);
        }
        Ok(TER::TesSuccess)
    }
}

impl Transactor for VaultDelete {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        match ctx.tx.get_h256(&sf::VAULT_ID) {
            Some(id) if !id.is_zero() => {}
            _ => return TER::TemMalformed,
        }
        if ctx.tx.contains(&sf::MEMO_DATA)
            && !ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_1)
        {
            return TER::TemDisabled;
        }
        if !valid_data_length(ctx.tx.get_vl(&sf::MEMO_DATA), K_MAX_DATA_PAYLOAD_LENGTH) {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        Self::preclaim_inner(ctx).unwrap_or(TER::TefInternal)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let vault_id = ctx
            .tx
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let vault_k = vault_keylet(vault_id);
        let Some(vault) = ctx.view.peek(&vault_k)? else {
            return Ok(TER::TefInternal);
        };

        // Destroy the asset holding.
        let asset = vault_asset(&vault)?;
        let pseudo = vault
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let ter = remove_empty_holding(ctx.view, &pseudo, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        if ctx.view.peek(&Keylet::account(&pseudo))?.is_none() {
            return Ok(TER::TefBadLedger);
        }

        // Destroy the share issuance directly (not via MPTokenIssuanceDestroy).
        let share_id = vault
            .get_h192(&sf::SHARE_MPT_ID)
            .ok_or(TxEngineError::MissingField("ShareMPTID"))?
            .0;
        let iss_k = Keylet::mptoken_issuance(&share_id);
        let Some(mpt) = ctx.view.peek(&iss_k)? else {
            return Ok(TER::TefInternal);
        };

        // Remove the owner's share MPToken if it exists.
        if ctx
            .view
            .peek(&Keylet::mptoken(&iss_k.key, &account))?
            .is_some()
        {
            let ter = remove_empty_holding(ctx.view, &account, &Issue::Mpt { mpt_id: share_id })?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }

        let mpt_page = mpt.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        if !owner_dir_remove(ctx.view, &pseudo, mpt_page, &iss_k.key, false)? {
            return Ok(TER::TefBadLedger);
        }
        let _ = adjust_owner_count(ctx.view, &pseudo, -1)?;
        ctx.view.erase(iss_k.key, mpt)?;

        // The pseudo-account's directory should have been deleted already.
        let pseudo_dir = Keylet::owner_dir(&pseudo);
        if ctx.view.peek(&pseudo_dir)?.is_some() {
            return Ok(TER::TecHasObligations);
        }

        // Destroy the pseudo-account.
        let pseudo_k = Keylet::account(&pseudo);
        let Some(pseudo_sle) = ctx.view.peek(&pseudo_k)? else {
            return Ok(TER::TefBadLedger);
        };
        if pseudo_sle.get_h256(&sf::VAULT_ID) != Some(vault_k.key) {
            return Ok(TER::TefBadLedger);
        }
        if pseudo_sle
            .get_amount(&sf::BALANCE)
            .is_some_and(|b| !b.is_zero())
        {
            return Ok(TER::TecHasObligations);
        }
        if pseudo_sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0) != 0 {
            return Ok(TER::TecHasObligations);
        }
        if ctx.view.exists(&pseudo_dir)? {
            return Ok(TER::TecHasObligations);
        }
        ctx.view.erase(pseudo_k.key, pseudo_sle)?;

        // Remove the vault from its owner's directory.
        let owner = vault
            .get_account(&sf::OWNER)
            .ok_or(TxEngineError::MissingField("Owner"))?;
        let vault_page = vault.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        if !owner_dir_remove(ctx.view, &owner, vault_page, &vault_k.key, false)? {
            return Ok(TER::TefBadLedger);
        }
        if ctx.view.peek(&Keylet::account(&owner))?.is_none() {
            return Ok(TER::TefBadLedger);
        }

        // The vault and its pseudo-account: OwnerCount -= 2.
        let _ = adjust_owner_count(ctx.view, &owner, -2)?;

        ctx.view.erase(vault_k.key, vault)?;
        Ok(TER::TesSuccess)
    }
}
