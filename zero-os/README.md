# Challenger Zero-OS

A **20 KB pure x86-64 assembly bare-metal XRPL Light Client OS** (`challenger-zero-os.elf`).

**No Linux. No Windows. No C. No Rust. No gcc. No libc. 0 GB disk.**

Boots directly from BIOS/GRUB/QEMU/Proxmox via Multiboot1 into 64-bit Long Mode in **<1 ms** (~960k CPU cycles), verifies XRPL cryptography and 16-way SHAMap Merkle proofs in Ring 0, brings up a bare-metal PCI `virtio-net` NIC with an in-kernel ARP/IPv4/TCP/WebSocket stack, and drops into an interactive Ring-0 serial/VGA shell.

## Numbers
- **Kernel binary**: `20,132 bytes` (~19.6 KB stripped Multiboot ELF; `15,381 bytes` of `.text` + `.rodata`)
- **Source**: `4,398 lines` of handwritten NASM across 10 files (`src/*.asm`)
- **Boot to 64-bit Long Mode**: ~963,000 CPU cycles (<1 ms)
- **SHA-512-Half**: ~3,000 cycles/op (pure x86-64)
- **Ed25519 verify**: ~3.54M cycles/op (GF(2²⁵⁵−19) 4×64-bit limbs, extended twisted Edwards coords)

## Architecture
| File | Purpose |
|---|---|
| `src/boot.asm` | Multiboot1 header → 32-bit → 2 MiB identity paging → 64-bit Long Mode |
| `src/console.asm` | COM1 (`0x3F8`) serial + VGA (`0xB8000`) dual output, hex/dec/XRP formatters |
| `src/sha512.asm` | Full FIPS 180-4 SHA-512 & XRPL SHA-512-Half (streaming + one-shot) |
| `src/sha256.asm` | Full FIPS 180-4 SHA-256 (for XRPL Base58Check double-SHA256) |
| `src/base58.asm` | XRPL `r...` Base58Check decoder + `AccountRoot` keylet (`SHA-512-Half(0x0061 \|\| AccountID)`) |
| `src/ed25519.asm` | Pure x86-64 RFC 8032 Ed25519 signature verifier (`[S]B == R + [k]A`, canonical `S < L`) |
| `src/xrpl.asm` | `LWR\0` ledger header hash/parser, 16-way SHAMap Merkle proof verifier (`MLN\0`/`MIN\0`), `STObject` `AccountRoot` extractor |
| `src/net.asm` | PCI `virtio-net` (`0x1AF4:0x1000`) driver, RX/TX virtqueues, ARP, IPv4, TCP, WebSocket Upgrade (`101 Switching Protocols`) |
| `src/main.asm` | Boot banner, 5-test cryptographic/XRPL self-test suite, relay connect, Ring-0 serial shell (`help`, `addr`, `bench`, `status`, `halt`) |

## Build & Boot

```bash
# Requires: nasm, ld (binutils), qemu-system-x86_64
cd zero-os
make

# Boot diskless in QEMU (0 GB disk, 64 MB RAM):
make run

# Boot with virtio-net PCI NIC (connects to xrpl-light-relay on host 10.0.2.2:8080):
make run-net
```
