# xrpl-light-ffi (iOS Swift & Android Kotlin)

UniFFI bindings around [`xrpl-light-core`](../xrpl-light-core) for native iOS and Android apps.

Native apps can embed `ChallengerLightVerifier` directly to verify XRPL UNL manifests, live `VAL\0` validator signatures, 80% quorum, `LWR\0` headers, and 16-way SHAMap Merkle proofs on-device—and can optionally expose a local `127.0.0.1:5005` JSON-RPC endpoint for other native apps.

## Build & Test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

## Generating Swift (iOS) & Kotlin (Android) Bindings

Build the dynamic library, then run `uniffi-bindgen` (`cargo install uniffi_bindgen` or via a small bindgen binary):

```bash
# Build host library for binding generation
cargo build --release

# Generate Swift bindings + C header + modulemap
uniffi-bindgen generate --library target/release/libxrpl_light_ffi.so --language swift --out-dir bindings/swift

# Generate Kotlin bindings
uniffi-bindgen generate --library target/release/libxrpl_light_ffi.so --language kotlin --out-dir bindings/kotlin
```

For cross-compilation:
- **iOS**: `rustup target add aarch64-apple-ios aarch64-apple-ios-sim` + `xcodebuild -create-xcframework`
- **Android**: `cargo install cargo-ndk && cargo ndk -t arm64-v8a -o bindings/jniLibs build --release`
