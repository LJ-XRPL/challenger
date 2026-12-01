; ============================================================================
; Challenger Zero-OS — Pure x86-64 Assembly Bare-Metal XRPL Light Client
; No Linux. No C. No Rust. No libc. 0 GB disk.
; ============================================================================

%include "boot.asm"
%include "console.asm"
%include "sha512.asm"
%include "sha256.asm"
%include "base58.asm"
%include "ed25519.asm"
%include "xrpl.asm"
%include "net.asm"
%include "main.asm"
