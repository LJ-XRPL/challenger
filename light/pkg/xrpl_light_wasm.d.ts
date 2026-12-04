/* tslint:disable */
/* eslint-disable */

/**
 * Stateful browser-side verifier for Challenger Light.
 */
export class LightVerifier {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Hex wrapper around [`Self::ingest_manifest_bytes`].
     */
    ingest_manifest(raw_hex: string): boolean;
    /**
     * Cryptographically verifies a live `TMManifest` (`MNF\0`) blob from raw bytes.
     */
    ingest_manifest_bytes(bytes: Uint8Array | number[]): boolean;
    /**
     * Cryptographically verifies a signed UNL JSON document against the pinned publisher key.
     */
    ingest_unl(unl_json: string, now_ripple_epoch: number): string;
    /**
     * Creates a new `LightVerifier` pinned to `publisher_key_hex` (33-byte hex public key).
     */
    constructor(publisher_key_hex: string);
    /**
     * Verifies a 16-way SHAMap Merkle proof for a classic `r...` XRPL address.
     */
    verify_account_proof(ledger_hash_hex: string, ledger_header_hex: string | null | undefined, address: string, path_hex_json: string): string;
    /**
     * Hex wrapper around [`Self::verify_ledger_header_bytes`].
     */
    verify_ledger_header(raw_hex: string): string;
    /**
     * Decodes a 118-byte (or 150-byte) raw `LedgerHeader` slice, recomputes its `LWR\0` hash,
     * and checks parent linkage & quorum status.
     */
    verify_ledger_header_bytes(bytes: Uint8Array | number[]): string;
    /**
     * Decodes a compact `0x04` proposal payload, verifies its `PRP\0` signature locally in WASM,
     * checks UNL membership, and updates live consensus round convergence state.
     */
    verify_proposal_bytes(bytes: Uint8Array | number[]): string;
    /**
     * Verifies a 16-way SHAMap Merkle proof for an arbitrary 32-byte state key against
     * `header.account_hash`.
     */
    verify_state_proof(ledger_hash_hex: string, ledger_header_hex: string | null | undefined, key_hex: string, path_hex_json: string): string;
    /**
     * Verifies a 16-way SHAMap Merkle proof for a transaction hash against `header.tx_hash`.
     */
    verify_tx_proof(ledger_hash_hex: string, ledger_header_hex: string | null | undefined, tx_hash_hex: string, path_hex_json: string): string;
    /**
     * Hex wrapper around [`Self::verify_validation_bytes`].
     */
    verify_validation(raw_hex: string): string;
    /**
     * Decodes a raw `STValidation` binary slice, verifies its `VAL\0` signature locally in WASM,
     * checks UNL membership, and updates quorum state.
     */
    verify_validation_bytes(bytes: Uint8Array | number[]): string;
}

/**
 * Converts a classic `r...` XRPL address into its 32-byte `AccountRoot` SHAMap keylet hex.
 */
export function account_to_keylet(address: string): string;

/**
 * Hard-locked pure native XRP `Payment` transaction builder and signer.
 */
export function pay_build_and_sign_xrp_payment(seed_hex: string, destination: string, amount_drops: string, sequence: number, fee_drops: string, last_ledger_seq: number, memo_opt?: string | null): string;

/**
 * Generates a fresh non-custodial Ed25519 XRPL wallet locally in WASM.
 */
export function pay_generate_wallet(): string;

/**
 * Signs a domain-separated `@handle -> rAddress` directory claim with Ed25519.
 */
export function pay_sign_handle_claim(seed_hex: string, handle: string, timestamp: bigint): string;

/**
 * Verifies a signed `@handle -> rAddress` directory claim locally in WASM.
 */
export function pay_verify_handle_claim(pub_key_hex: string, address: string, handle: string, timestamp: bigint, sig_hex: string): boolean;

/**
 * Derives `{ pub_key_hex, address }` from a 32-byte Ed25519 seed hex string.
 */
export function pay_wallet_from_seed(seed_hex: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_lightverifier_free: (a: number, b: number) => void;
    readonly account_to_keylet: (a: number, b: number) => [number, number, number, number];
    readonly lightverifier_ingest_manifest: (a: number, b: number, c: number) => [number, number, number];
    readonly lightverifier_ingest_manifest_bytes: (a: number, b: number, c: number) => number;
    readonly lightverifier_ingest_unl: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly lightverifier_new: (a: number, b: number) => [number, number, number];
    readonly lightverifier_verify_account_proof: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly lightverifier_verify_ledger_header: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lightverifier_verify_ledger_header_bytes: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lightverifier_verify_proposal_bytes: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lightverifier_verify_state_proof: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly lightverifier_verify_tx_proof: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => [number, number, number, number];
    readonly lightverifier_verify_validation: (a: number, b: number, c: number) => [number, number, number, number];
    readonly lightverifier_verify_validation_bytes: (a: number, b: number, c: number) => [number, number, number, number];
    readonly pay_build_and_sign_xrp_payment: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number) => [number, number, number, number];
    readonly pay_generate_wallet: () => [number, number, number, number];
    readonly pay_sign_handle_claim: (a: number, b: number, c: number, d: number, e: bigint) => [number, number, number, number];
    readonly pay_verify_handle_claim: (a: number, b: number, c: number, d: number, e: number, f: number, g: bigint, h: number, i: number) => [number, number, number];
    readonly pay_wallet_from_seed: (a: number, b: number) => [number, number, number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
