; ============================================================================
; base58.asm — Pure x86-64 XRPL Base58Check Decoder & AccountRoot Keylet
;
; XRPL Alphabet: rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz
;
; Exported functions (System V AMD64 ABI):
;   xrpl_decode_address(rdi = out_20, rsi = str_ptr, rdx = str_len) -> rax
;       Returns 0 on success, -1 on invalid char / length / version / checksum.
;   xrpl_account_keylet(rdi = out_32, rsi = acct_20)
;       Computes sha512_half([0x00, 0x61] || acct_20) -> 32-byte keylet.
; ============================================================================

section .text
bits 64

; ----------------------------------------------------------------------------
; xrpl_decode_address(rdi = out_20, rsi = str_ptr, rdx = str_len) -> rax
; ----------------------------------------------------------------------------
xrpl_decode_address:
    push rbx
    push r12
    push r13
    push r14
    ; Stack layout (104 bytes, 16-byte aligned with 4 pushes + ret):
    ;   [rsp +  0 .. 24] : decoded 25-byte buffer (ver || acct20 || csum4)
    ;   [rsp + 32 .. 63] : sha256 pass 1 (32 bytes)
    ;   [rsp + 64 .. 95] : sha256 pass 2 (32 bytes)
    sub rsp, 104

    mov rbx, rdi                    ; rbx = out_20
    mov r12, rsi                    ; r12 = str_ptr
    mov r13, rdx                    ; r13 = str_len

    ; Classic XRPL addresses are 25..35 Base58 chars
    cmp r13, 25
    jb .fail
    cmp r13, 35
    ja .fail

    ; Zero 25-byte decode buffer (zero 32 bytes for simplicity)
    xor eax, eax
    mov [rsp +  0], rax
    mov [rsp +  8], rax
    mov [rsp + 16], rax
    mov [rsp + 24], rax

    ; Count leading 'r' (digit 0) characters
    xor r14d, r14d
.count_lead_r:
    cmp r14, r13
    jae .lead_r_done
    cmp byte [r12 + r14], 'r'
    jne .lead_r_done
    inc r14
    jmp .count_lead_r
.lead_r_done:

    ; Decode Base58 string into 25-byte big-endian buffer
    lea r8, [rel xrpl_b58_lut]
    xor ecx, ecx                    ; i = 0 .. str_len-1
.char_loop:
    cmp rcx, r13
    jae .decode_done

    movzx eax, byte [r12 + rcx]
    cmp eax, 128
    jae .fail
    movzx eax, byte [r8 + rax]
    cmp eax, 0xFF
    je .fail

    ; Multiply buf[0..24] by 58 and add carry (eax)
    mov r9d, 24
.mul_loop:
    movzx edx, byte [rsp + r9]
    imul edx, edx, 58
    add eax, edx
    mov [rsp + r9], al
    shr eax, 8
    dec r9d
    jns .mul_loop

    ; Overflow past 25 bytes?
    test eax, eax
    jnz .fail

    inc rcx
    jmp .char_loop

.decode_done:
    ; Version byte must be 0x00 (AccountID)
    cmp byte [rsp + 0], 0
    jne .fail

    ; Verify leading 'r' count matches leading 0x00 bytes in decoded buffer
    xor ecx, ecx
.count_lead_0:
    cmp ecx, 25
    jae .lead_0_done
    cmp byte [rsp + rcx], 0
    jne .lead_0_done
    inc ecx
    jmp .count_lead_0
.lead_0_done:
    cmp rcx, r14
    jne .fail

    ; Double-SHA256 checksum over buf[0..20] (21 bytes)
    lea rdi, [rsp + 32]             ; hash1
    mov rsi, rsp                    ; buf
    mov edx, 21
    call sha256_hash

    lea rdi, [rsp + 64]             ; hash2
    lea rsi, [rsp + 32]             ; hash1
    mov edx, 32
    call sha256_hash

    ; Compare first 4 bytes of hash2 against buf[21..24]
    mov eax, [rsp + 64]
    cmp eax, [rsp + 21]
    jne .fail

    ; Copy 20-byte AccountID (buf[1..20]) to out_20
    mov rdi, rbx
    lea rsi, [rsp + 1]
    mov ecx, 20
    rep movsb

    xor eax, eax                    ; return 0 (success)
    jmp .exit

.fail:
    mov rax, -1
.exit:
    add rsp, 104
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; xrpl_account_keylet(rdi = out_32, rsi = acct_20)
; Computes sha512_half([0x00, 0x61] || acct_20) -> 32-byte AccountRoot keylet.
; ----------------------------------------------------------------------------
xrpl_account_keylet:
    sub rsp, 40                     ; 22-byte input buffer + alignment

    mov byte [rsp + 0], 0x00
    mov byte [rsp + 1], 0x61        ; 'a' (ltACCOUNT_ROOT)

    push rdi                        ; save out_32
    lea rdi, [rsp + 8 + 2]          ; &buf[2]
    mov ecx, 20
    rep movsb
    pop rdi                         ; restore out_32

    mov rsi, rsp                    ; msg = [0x00, 0x61] || acct_20
    mov edx, 22                     ; len = 22
    call sha512_half

    add rsp, 40
    ret

section .rodata
; ASCII 0..127 -> XRPL Base58 digit (0..57), or 0xFF if invalid
xrpl_b58_lut:
    db 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    db 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    db 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    db 0xff, 0x32, 0x21, 0x07, 0x15, 0x29, 0x28, 0x1b, 0x2d, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    db 0xff, 0x36, 0x0a, 0x26, 0x0c, 0x0e, 0x2f, 0x0f, 0x10, 0xff, 0x11, 0x12, 0x13, 0x14, 0x0d, 0xff
    db 0x16, 0x17, 0x18, 0x19, 0x1a, 0x0b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0xff, 0xff, 0xff, 0xff, 0xff
    db 0xff, 0x05, 0x22, 0x23, 0x24, 0x25, 0x06, 0x27, 0x03, 0x31, 0x2a, 0x2b, 0xff, 0x2c, 0x04, 0x2e
    db 0x01, 0x30, 0x00, 0x02, 0x33, 0x34, 0x35, 0x09, 0x37, 0x38, 0x39, 0xff, 0xff, 0xff, 0xff, 0xff
