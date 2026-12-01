; ============================================================================
; main.asm — Challenger Zero-OS Entry, Crypto/XRPL Self-Tests & Serial Shell
; ============================================================================

section .text
bits 64

; ----------------------------------------------------------------------------
; Helper: read 64-bit TSC into RAX
; ----------------------------------------------------------------------------
main_rdtsc:
    rdtsc
    shl rdx, 32
    or  rax, rdx
    ret

; ----------------------------------------------------------------------------
; Helper: print MAC address at RSI as XX:XX:XX:XX:XX:XX
; ----------------------------------------------------------------------------
main_print_mac:
    push rbx
    push r12
    mov r12, rsi
    xor ebx, ebx
.mac_byte:
    lea rsi, [r12 + rbx]
    mov rcx, 1
    call print_hex
    inc ebx
    cmp ebx, 6
    jae .done
    mov al, ':'
    call putc
    jmp .mac_byte
.done:
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; Helper: print test result ("[PASS] (<cycles> cycles)\n" or "[FAIL] ...")
; edi = 1 for pass, 0 for fail; rsi = cycles
; ----------------------------------------------------------------------------
main_print_result:
    push rbx
    mov rbx, rsi
    test edi, edi
    jz .fail
    inc dword [main_tests_passed]
    lea rsi, [str_pass]
    call puts
    jmp .cycles
.fail:
    lea rsi, [str_fail]
    call puts
.cycles:
    mov rax, rbx
    call print_u64
    lea rsi, [str_cycles_rp_nl]
    call puts
    pop rbx
    ret

; ============================================================================
; kernel_main — called by boot.asm in 64-bit Ring-0 Long Mode
; ============================================================================
kernel_main:
    call console_init

    ; Compute boot cycles since _start
    call main_rdtsc
    sub rax, [boot_tsc]
    mov [main_boot_cycles], rax

    ; Print banner
    lea rsi, [str_banner]
    call puts
    lea rsi, [str_boot_pfx]
    call puts
    mov rax, [main_boot_cycles]
    call print_u64
    lea rsi, [str_cycles_nl]
    call puts
    mov al, 10
    call putc

    ; Run built-in cryptographic & XRPL verification self-tests
    mov dword [main_tests_passed], 0
    call main_run_self_tests

    ; Initialize virtio-net NIC if attached
    mov al, 10
    call putc
    call net_init
    test rax, rax
    jz .no_nic

    lea rsi, [str_net_ready]
    call puts
    lea rsi, [net_mac]
    call main_print_mac
    mov al, 10
    call putc

    lea rsi, [str_net_conn]
    call puts
    mov edi, 0x0202000A                 ; 10.0.2.2 in network byte order
    mov si, 8080
    call net_connect_relay
    test rax, rax
    jz .net_offline
    lea rsi, [str_net_ok]
    call puts
    jmp .start_shell

.net_offline:
    lea rsi, [str_net_off]
    call puts
    jmp .start_shell

.no_nic:
    lea rsi, [str_net_none]
    call puts

.start_shell:
    mov al, 10
    call putc
    lea rsi, [str_shell_hint]
    call puts
    jmp main_shell_loop

; ============================================================================
; Self-Test Suite (5 tests)
; ============================================================================
main_run_self_tests:
    push rbx
    push rbp
    push r12
    push r13

    ; ------------------------------------------------------------------------
    ; Test 1: SHA-256("abc")
    ; ------------------------------------------------------------------------
    lea rsi, [str_t1]
    call puts
    call main_rdtsc
    mov r12, rax

    lea rdi, [main_hash32]
    lea rsi, [str_abc]
    mov rdx, 3
    call sha256_hash

    call main_rdtsc
    sub rax, r12
    mov r13, rax

    lea rdi, [main_hash32]
    lea rsi, [vec_sha256_abc]
    mov rcx, 32
    call memcmp
    sete al
    movzx edi, al
    mov rsi, r13
    call main_print_result

    ; ------------------------------------------------------------------------
    ; Test 2: SHA-512-Half("abc")
    ; ------------------------------------------------------------------------
    lea rsi, [str_t2]
    call puts
    call main_rdtsc
    mov r12, rax

    lea rdi, [main_hash32]
    lea rsi, [str_abc]
    mov rdx, 3
    call sha512_half

    call main_rdtsc
    sub rax, r12
    mov r13, rax

    lea rdi, [main_hash32]
    lea rsi, [vec_sha512h_abc]
    mov rcx, 32
    call memcmp
    sete al
    movzx edi, al
    mov rsi, r13
    call main_print_result

    ; ------------------------------------------------------------------------
    ; Test 3: XRPL Base58Check + AccountRoot Keylet (genesis account)
    ; ------------------------------------------------------------------------
    lea rsi, [str_t3]
    call puts
    call main_rdtsc
    mov r12, rax

    lea rdi, [main_acct20]
    lea rsi, [str_genesis_addr]
    mov rdx, 34
    call xrpl_decode_address
    mov rbx, rax

    lea rdi, [main_keylet32]
    lea rsi, [main_acct20]
    call xrpl_account_keylet

    call main_rdtsc
    sub rax, r12
    mov r13, rax

    xor edi, edi
    test rbx, rbx
    jnz .t3_done
    lea rdi, [main_acct20]
    lea rsi, [vec_genesis_acct]
    mov rcx, 20
    call memcmp
    jne .t3_fail
    lea rdi, [main_keylet32]
    lea rsi, [vec_genesis_keylet]
    mov rcx, 32
    call memcmp
    jne .t3_fail
    mov edi, 1
    jmp .t3_done
.t3_fail:
    xor edi, edi
.t3_done:
    mov rsi, r13
    call main_print_result

    ; ------------------------------------------------------------------------
    ; Test 4: Ed25519 RFC 8032 Vector #1 + 1-bit flip rejection
    ; ------------------------------------------------------------------------
    lea rsi, [str_t4]
    call puts
    call main_rdtsc
    mov r12, rax

    lea rdi, [vec_ed25519_sig]
    lea rsi, [vec_ed25519_pk]
    lea rdx, [str_abc]                  ; unused (len=0)
    xor ecx, ecx
    call ed25519_verify
    mov rbx, rax

    call main_rdtsc
    sub rax, r12
    mov r13, rax

    ; Copy sig and flip 1 bit -> must fail (return 0)
    lea rdi, [main_sig_buf]
    lea rsi, [vec_ed25519_sig]
    mov rcx, 64
    call memcpy
    xor byte [main_sig_buf], 0x01
    lea rdi, [main_sig_buf]
    lea rsi, [vec_ed25519_pk]
    lea rdx, [str_abc]
    xor ecx, ecx
    call ed25519_verify

    xor edi, edi
    cmp rbx, 1
    jne .t4_done
    test rax, rax
    jnz .t4_done
    mov edi, 1
.t4_done:
    mov rsi, r13
    call main_print_result

    ; ------------------------------------------------------------------------
    ; Test 5: XRPL LWR\0 Header + 16-way SHAMap Proof + STObject AccountRoot
    ; ------------------------------------------------------------------------
    lea rsi, [str_t5]
    call puts
    call main_rdtsc
    mov r12, rax

    ; Copy genesis AccountRoot SLE into mutable buffer
    lea rdi, [main_sle_buf]
    lea rsi, [vec_genesis_sle]
    mov rcx, vec_genesis_sle_len
    call memcpy

    ; Compute leaf hash = SHA512-Half("MLN\0" || sle || keylet32)
    lea rdi, [main_tmp_buf]
    mov dword [rdi], 0x004E4C4D         ; "MLN\0"
    add rdi, 4
    lea rsi, [main_sle_buf]
    mov rcx, vec_genesis_sle_len
    call memcpy
    add rdi, vec_genesis_sle_len
    lea rsi, [vec_genesis_keylet]
    mov rcx, 32
    call memcpy

    lea rdi, [main_leaf_hash]
    lea rsi, [main_tmp_buf]
    mov edx, 4 + vec_genesis_sle_len + 32
    call sha512_half

    ; Build 1-level 512-byte inner node (zeroed, branch = keylet[0] >> 4 = 2)
    lea rdi, [main_inner_512]
    xor eax, eax
    mov ecx, 512 / 4
    rep stosd

    movzx eax, byte [vec_genesis_keylet]
    shr eax, 4
    shl eax, 5                          ; branch * 32
    lea rdi, [main_inner_512]
    add rdi, rax
    lea rsi, [main_leaf_hash]
    mov rcx, 32
    call memcpy

    ; Compute account_hash root = SHA512-Half("MIN\0" || inner_512)
    lea rdi, [main_tmp_buf]
    mov dword [rdi], 0x004E494D         ; "MIN\0"
    add rdi, 4
    lea rsi, [main_inner_512]
    mov rcx, 512
    call memcpy

    lea rdi, [main_root32]
    lea rsi, [main_tmp_buf]
    mov edx, 516
    call sha512_half

    ; Build 118-byte LWR\0 ledger header with seq=1, drops=100e15, account_hash=root32
    lea rdi, [main_hdr118]
    xor eax, eax
    mov ecx, 118
    rep stosb
    lea rbx, [main_hdr118]
    mov dword [rbx + 0], 0x01000000     ; seq = 1 (BE)
    mov rax, 100000000000000000         ; 100B XRP in drops
    bswap rax
    mov [rbx + 4], rax
    lea rdi, [rbx + 76]
    lea rsi, [main_root32]
    mov rcx, 32
    call memcpy
    mov byte [rbx + 116], 10            ; close_time_resolution

    ; Verify LWR\0 header hash & parse header
    lea rdi, [main_ledger_hash]
    lea rsi, [main_hdr118]
    call xrpl_verify_ledger_header

    lea rsi, [main_hdr118]
    lea rdi, [main_parsed_hdr]
    call xrpl_parse_header

    ; Verify valid 1-level SHAMap proof -> must return 1
    lea rdi, [main_parsed_hdr + 80]     ; parsed account_hash
    lea rsi, [vec_genesis_keylet]
    lea rdx, [main_sle_buf]
    mov rcx, vec_genesis_sle_len
    lea r8, [main_inner_512]
    mov r9, 1
    call xrpl_verify_shamap_leaf_proof
    mov rbx, rax

    ; Tamper 1 drop in Balance (last byte of Balance at offset 27) -> must return 0
    xor byte [main_sle_buf + 27], 0x01
    lea rdi, [main_parsed_hdr + 80]
    lea rsi, [vec_genesis_keylet]
    lea rdx, [main_sle_buf]
    mov rcx, vec_genesis_sle_len
    lea r8, [main_inner_512]
    mov r9, 1
    call xrpl_verify_shamap_leaf_proof
    mov rbp, rax
    xor byte [main_sle_buf + 27], 0x01  ; restore

    ; Parse AccountRoot STObject
    lea rsi, [main_sle_buf]
    mov rdx, vec_genesis_sle_len
    lea rdi, [main_acct_info]
    call xrpl_parse_account_root

    call main_rdtsc
    sub rax, r12
    mov r13, rax

    ; Validate: proof_ok==1, tamper_ok==0, balance==100e15, seq==1, owners==0
    xor edi, edi
    cmp rbx, 1
    jne .t5_done
    test rbp, rbp
    jnz .t5_done
    mov rax, 100000000000000000
    cmp [main_acct_info + 0], rax
    jne .t5_done
    cmp dword [main_acct_info + 8], 1
    jne .t5_done
    cmp dword [main_acct_info + 12], 0
    jne .t5_done
    mov edi, 1
.t5_done:
    mov rsi, r13
    push rdi
    call main_print_result
    pop rdi
    test edi, edi
    jz .t5_skip_bal

    lea rsi, [str_t5_bal]
    call puts
    mov rax, [main_acct_info + 0]
    call print_xrp_drops
    lea rsi, [str_t5_seq]
    call puts
    mov eax, [main_acct_info + 8]
    call print_u64
    lea rsi, [str_t5_own]
    call puts
    mov eax, [main_acct_info + 12]
    call print_u64
    lea rsi, [str_rparen_nl]
    call puts
.t5_skip_bal:

    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ============================================================================
; Interactive Ring-0 Serial Shell
; ============================================================================
main_shell_loop:
    lea rsi, [str_prompt]
    call puts
    xor ebx, ebx                        ; ebx = command length

.read_char:
    call serial_try_getc
    jnz .got_char
    cmp byte [net_ready], 0
    je .idle_pause
    call net_poll
.idle_pause:
    pause
    jmp .read_char

.got_char:
    cmp al, 13                          ; CR
    je .exec_line
    cmp al, 10                          ; LF
    je .exec_line
    cmp al, 8                           ; BS
    je .backspace
    cmp al, 127                         ; DEL
    je .backspace
    cmp al, 0x20
    jb .read_char
    cmp al, 0x7E
    ja .read_char
    cmp ebx, 126
    jae .read_char
    lea rdi, [main_cmd_buf]
    mov [rdi + rbx], al
    inc ebx
    call putc
    jmp .read_char

.backspace:
    test ebx, ebx
    jz .read_char
    dec ebx
    mov al, 8
    call putc
    mov al, ' '
    call putc
    mov al, 8
    call putc
    jmp .read_char

.exec_line:
    mov al, 10
    call putc
    lea rdi, [main_cmd_buf]
    mov byte [rdi + rbx], 0
    test ebx, ebx
    jz main_shell_loop

    call main_dispatch_cmd
    jmp main_shell_loop

; ----------------------------------------------------------------------------
; Command Dispatcher (uses main_cmd_buf, length in ebx)
; ----------------------------------------------------------------------------
main_dispatch_cmd:
    push rbx
    push r12
    push r13

    ; "help"
    cmp ebx, 4
    jne .chk_bench
    lea rdi, [main_cmd_buf]
    lea rsi, [cmd_help]
    mov rcx, 4
    call memcmp
    jne .chk_bench
    lea rsi, [str_help_text]
    call puts
    jmp .done

.chk_bench:
    cmp ebx, 5
    jne .chk_status
    lea rdi, [main_cmd_buf]
    lea rsi, [cmd_bench]
    mov rcx, 5
    call memcmp
    jne .chk_status
    call main_cmd_bench
    jmp .done

.chk_status:
    cmp ebx, 6
    jne .chk_halt
    lea rdi, [main_cmd_buf]
    lea rsi, [cmd_status]
    mov rcx, 6
    call memcmp
    jne .chk_halt
    call main_cmd_status
    jmp .done

.chk_halt:
    cmp ebx, 4
    jne .chk_addr
    lea rdi, [main_cmd_buf]
    lea rsi, [cmd_halt]
    mov rcx, 4
    call memcmp
    jne .chk_addr
    lea rsi, [str_halting]
    call puts
    ; QEMU PIIX4 / Bochs ACPI poweroff
    mov dx, 0x604
    mov ax, 0x2000
    out dx, ax
    mov dx, 0xB004
    mov ax, 0x2000
    out dx, ax
    cli
.halt_forever:
    hlt
    jmp .halt_forever

.chk_addr:
    cmp ebx, 5
    jb .unknown
    lea rdi, [main_cmd_buf]
    lea rsi, [cmd_addr]
    mov rcx, 5
    call memcmp
    jne .unknown

    ; Skip leading spaces after "addr "
    lea r12, [main_cmd_buf + 5]
    mov r13d, ebx
    sub r13d, 5
.skip_sp:
    test r13d, r13d
    jz .addr_err
    cmp byte [r12], ' '
    jne .decode_addr
    inc r12
    dec r13d
    jmp .skip_sp

.decode_addr:
    lea rdi, [main_acct20]
    mov rsi, r12
    mov rdx, r13
    call xrpl_decode_address
    test rax, rax
    jnz .addr_err

    lea rdi, [main_keylet32]
    lea rsi, [main_acct20]
    call xrpl_account_keylet

    lea rsi, [str_acct_id]
    call puts
    lea rsi, [main_acct20]
    mov rcx, 20
    call print_hex
    mov al, 10
    call putc

    lea rsi, [str_keylet]
    call puts
    lea rsi, [main_keylet32]
    mov rcx, 32
    call print_hex
    mov al, 10
    call putc
    jmp .done

.addr_err:
    lea rsi, [str_addr_err]
    call puts
    jmp .done

.unknown:
    lea rsi, [str_unknown]
    call puts

.done:
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; Shell command: bench
; ----------------------------------------------------------------------------
main_cmd_bench:
    push rbx
    push r12

    ; Benchmark SHA-512-Half (1000 iterations)
    call main_rdtsc
    mov r12, rax
    mov ebx, 1000
.b_sha:
    lea rdi, [main_hash32]
    lea rsi, [str_abc]
    mov rdx, 3
    call sha512_half
    dec ebx
    jnz .b_sha
    call main_rdtsc
    sub rax, r12
    xor edx, edx
    mov rcx, 1000
    div rcx
    lea rsi, [str_bench_sha]
    call puts
    call print_u64
    lea rsi, [str_cyc_op]
    call puts

    ; Benchmark Ed25519 verify (10 iterations)
    call main_rdtsc
    mov r12, rax
    mov ebx, 10
.b_ed:
    lea rdi, [vec_ed25519_sig]
    lea rsi, [vec_ed25519_pk]
    lea rdx, [str_abc]
    xor ecx, ecx
    call ed25519_verify
    dec ebx
    jnz .b_ed
    call main_rdtsc
    sub rax, r12
    xor edx, edx
    mov rcx, 10
    div rcx
    lea rsi, [str_bench_ed]
    call puts
    call print_u64
    lea rsi, [str_cyc_op]
    call puts

    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; Shell command: status
; ----------------------------------------------------------------------------
main_cmd_status:
    lea rsi, [str_st_boot]
    call puts
    mov rax, [main_boot_cycles]
    call print_u64
    lea rsi, [str_cycles_nl]
    call puts

    lea rsi, [str_st_tests]
    call puts
    mov eax, [main_tests_passed]
    call print_u64
    lea rsi, [str_st_of5]
    call puts

    lea rsi, [str_st_nic]
    call puts
    cmp byte [net_ready], 0
    je .st_no_nic
    lea rsi, [str_st_up]
    call puts
    lea rsi, [net_mac]
    call main_print_mac
    cmp byte [net_ws_connected], 0
    je .st_ws_off
    lea rsi, [str_st_ws_on]
    call puts
    ret
.st_ws_off:
    lea rsi, [str_st_ws_off]
    call puts
    ret
.st_no_nic:
    lea rsi, [str_st_none]
    call puts
    ret

; ============================================================================
section .rodata

str_banner:
    db "==========================================================================", 10
    db " CHALLENGER ZERO-OS v0.1 - Pure x86-64 Assembly Bare-Metal XRPL Light Client", 10
    db " No Linux | No C | No Rust | No libc | 0 GB Disk | Ring-0 Long Mode", 10
    db "==========================================================================", 10, 0

str_boot_pfx:     db "[BOOT] Ring-0 Long Mode ready in ", 0
str_cycles_nl:    db " cycles", 10, 0
str_cycles_rp_nl: db " cycles)", 10, 0
str_pass:         db "[PASS] (", 0
str_fail:         db "[FAIL] (", 0

str_t1:         db "[TEST 1/5] SHA-256 ('abc') ......................... ", 0
str_t2:         db "[TEST 2/5] SHA-512-Half ('abc') .................... ", 0
str_t3:         db "[TEST 3/5] XRPL Base58Check + AccountRoot Keylet ... ", 0
str_t4:         db "[TEST 4/5] Ed25519 RFC 8032 #1 + Tamper Reject ..... ", 0
str_t5:         db "[TEST 5/5] XRPL LWR\0 + SHAMap Proof + AccountRoot . ", 0
str_t5_bal:     db "           Verified Genesis Balance: ", 0
str_t5_seq:     db " (Seq=", 0
str_t5_own:     db ", Owners=", 0
str_rparen_nl:  db ")", 10, 0

str_net_ready:  db "[NET] virtio-net PCI ready, MAC ", 0
str_net_conn:   db "[NET] Connecting to relay 10.0.2.2:8080 (ARP->TCP->WS)... ", 0
str_net_ok:     db "CONNECTED (HTTP 101)", 10, 0
str_net_off:    db "OFFLINE (timeout/refused)", 10, 0
str_net_none:   db "[NET] No virtio-net NIC (run make run-net to attach)", 10, 0

str_shell_hint: db "Type 'help' for Ring-0 serial shell commands.", 10, 0
str_prompt:     db "xrpl-asm> ", 0
str_unknown:    db "Unknown command. Type 'help'.", 10, 0
str_halting:    db "Powering off Challenger Zero-OS...", 10, 0
str_acct_id:    db "  AccountID: ", 0
str_keylet:     db "  Keylet:    ", 0
str_addr_err:   db "Invalid XRPL Base58Check address.", 10, 0

str_help_text:
    db "Commands:", 10
    db "  help            Show this command list", 10
    db "  addr <rAddress> Decode XRPL Base58Check -> AccountID + SHAMap Keylet", 10
    db "  bench           Benchmark SHA-512-Half & Ed25519 verify (CPU cycles)", 10
    db "  status          Show Ring-0 boot cycles, self-tests & NIC status", 10
    db "  halt            Clean ACPI/QEMU poweroff", 10, 0

str_bench_sha:  db "  SHA-512-Half (1000x): ", 0
str_bench_ed:   db "  Ed25519 verify (10x): ", 0
str_cyc_op:     db " cycles/op", 10, 0

str_st_boot:    db "  Boot time:  ", 0
str_st_tests:   db "  Self-tests: ", 0
str_st_of5:     db "/5 PASS", 10, 0
str_st_nic:     db "  NIC:        ", 0
str_st_up:      db "virtio-net UP, MAC ", 0
str_st_ws_on:   db " (WS relay CONNECTED)", 10, 0
str_st_ws_off:  db " (WS relay offline)", 10, 0
str_st_none:    db "none", 10, 0

cmd_help:       db "help"
cmd_bench:      db "bench"
cmd_status:     db "status"
cmd_halt:       db "halt"
cmd_addr:       db "addr "

str_abc:        db "abc"
str_genesis_addr: db "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"

; Expected SHA-256("abc")
vec_sha256_abc:
    db 0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA
    db 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23
    db 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C
    db 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD

; Expected SHA-512-Half("abc")
vec_sha512h_abc:
    db 0xDD, 0xAF, 0x35, 0xA1, 0x93, 0x61, 0x7A, 0xBA
    db 0xCC, 0x41, 0x73, 0x49, 0xAE, 0x20, 0x41, 0x31
    db 0x12, 0xE6, 0xFA, 0x4E, 0x89, 0xA9, 0x7E, 0xA2
    db 0x0A, 0x9E, 0xEE, 0xE6, 0x4B, 0x55, 0xD3, 0x9A

; Expected XRPL Genesis AccountID & AccountRoot Keylet
vec_genesis_acct:
    db 0xB5, 0xF7, 0x62, 0x79, 0x8A, 0x53, 0xD5, 0x43
    db 0xA0, 0x14, 0xCA, 0xF8, 0xB2, 0x97, 0xCF, 0xF8
    db 0xF2, 0xF9, 0x37, 0xE8

vec_genesis_keylet:
    db 0x2B, 0x6A, 0xC2, 0x32, 0xAA, 0x4C, 0x4B, 0xE4
    db 0x1B, 0xF4, 0x9D, 0x24, 0x59, 0xFA, 0x4A, 0x03
    db 0x47, 0xE1, 0xB5, 0x43, 0xA4, 0xC9, 0x2F, 0xCE
    db 0xE0, 0x82, 0x1C, 0x02, 0x01, 0xE2, 0xE9, 0xA8

; Ed25519 RFC 8032 Test Vector #1 (empty message)
vec_ed25519_pk:
    db 0xD7, 0x5A, 0x98, 0x01, 0x82, 0xB1, 0x0A, 0xB7
    db 0xD5, 0x4B, 0xFE, 0xD3, 0xC9, 0x64, 0x07, 0x3A
    db 0x0E, 0xE1, 0x72, 0xF3, 0xDA, 0xA6, 0x23, 0x25
    db 0xAF, 0x02, 0x1A, 0x68, 0xF7, 0x07, 0x51, 0x1A

vec_ed25519_sig:
    db 0xE5, 0x56, 0x43, 0x00, 0xC3, 0x60, 0xAC, 0x72
    db 0x90, 0x86, 0xE2, 0xCC, 0x80, 0x6E, 0x82, 0x8A
    db 0x84, 0x87, 0x7F, 0x1E, 0xB8, 0xE5, 0xD9, 0x74
    db 0xD8, 0x73, 0xE0, 0x65, 0x22, 0x49, 0x01, 0x55
    db 0x5F, 0xB8, 0x82, 0x15, 0x90, 0xA3, 0x3B, 0xAC
    db 0xC6, 0x1E, 0x39, 0x70, 0x1C, 0xF9, 0xB4, 0x6B
    db 0xD2, 0x5B, 0xF5, 0xF0, 0x59, 0x5B, 0xBE, 0x24
    db 0x65, 0x51, 0x41, 0x43, 0x8E, 0x7A, 0x10, 0x0B

; Canonical XRPL AccountRoot STObject for Genesis Account:
;   [0..2]   LedgerEntryType (type=1, field=1 -> 0x11): 0x0061 ('a')
;   [3..7]   Flags           (type=2, field=2 -> 0x22): 0
;   [8..12]  Sequence        (type=2, field=4 -> 0x24): 1
;   [13..18] OwnerCount      (type=2, field=22 -> 0x20,0x16): 0
;   [19..27] Balance         (type=6, field=1 -> 0x61): 0x416345785D8A0000 (100B XRP)
;   [28..49] Account         (type=8, field=1 -> 0x81, len=0x14, 20B genesis acct)
vec_genesis_sle:
    db 0x11, 0x00, 0x61
    db 0x22, 0x00, 0x00, 0x00, 0x00
    db 0x24, 0x00, 0x00, 0x00, 0x01
    db 0x20, 0x16, 0x00, 0x00, 0x00, 0x00
    db 0x61, 0x41, 0x63, 0x45, 0x78, 0x5D, 0x8A, 0x00, 0x00
    db 0x81, 0x14
    db 0xB5, 0xF7, 0x62, 0x79, 0x8A, 0x53, 0xD5, 0x43
    db 0xA0, 0x14, 0xCA, 0xF8, 0xB2, 0x97, 0xCF, 0xF8
    db 0xF2, 0xF9, 0x37, 0xE8
vec_genesis_sle_len equ $ - vec_genesis_sle

; ============================================================================
section .bss
alignb 16
main_boot_cycles:   resq 1
main_tests_passed:  resd 1
main_hash32:        resb 32
main_acct20:        resb 20
main_keylet32:      resb 32
main_sig_buf:       resb 64
main_sle_buf:       resb 64
main_leaf_hash:     resb 32
main_root32:        resb 32
main_ledger_hash:   resb 32
main_inner_512:     resb 512
main_tmp_buf:       resb 544
main_hdr118:        resb 128
main_parsed_hdr:    resb 128
main_acct_info:     resb 32
main_cmd_buf:       resb 128
