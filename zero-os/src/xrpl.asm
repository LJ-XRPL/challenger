; ============================================================================
; xrpl.asm — Pure x86-64 XRPL Ledger Header, SHAMap Proof & AccountRoot Parser
; Exports:
;   xrpl_verify_ledger_header(rdi=out_hash32, rsi=hdr_118) -> rax (0=ok)
;   xrpl_parse_header(rsi=hdr_118, rdi=out_parsed)
;   xrpl_verify_shamap_leaf_proof(rdi=root32, rsi=key32, rdx=leaf_payload,
;       rcx=leaf_len, r8=inner_nodes_512_ptr, r9=inner_count) -> rax (1/0)
;   xrpl_parse_account_root(rsi=sle, rdx=len, rdi=out_acct_info) -> rax (0=ok)
; ============================================================================

section .text
bits 64

; ----------------------------------------------------------------------------
; xrpl_verify_ledger_header(rdi=out_hash32, rsi=hdr_118) -> rax (0=ok)
; Computes SHA-512-Half("LWR\0" || hdr_118) (122 bytes) -> out_hash32
; ----------------------------------------------------------------------------
xrpl_verify_ledger_header:
    push r12
    sub rsp, 128                    ; 122-byte buffer (16B aligned with push)
    mov r12, rdi                    ; save out_hash32
    ; Prefix "LWR\0" = 0x0052574C in little-endian dword
    mov dword [rsp + 0], 0x0052574C
    ; Copy 118 bytes of hdr_118 into [rsp + 4]
    lea rdi, [rsp + 4]
    mov ecx, 118
    rep movsb
    ; SHA-512-Half(out_hash32, rsp, 122)
    mov rdi, r12
    mov rsi, rsp
    mov edx, 122
    call sha512_half
    xor eax, eax
    add rsp, 128
    pop r12
    ret

; ----------------------------------------------------------------------------
; xrpl_parse_header(rsi=hdr_118, rdi=out_parsed)
;   [rdi+0]   u32 ledger_seq  (LE, from hdr[0..4] BE)
;   [rdi+8]   u64 total_coins (LE, from hdr[4..12] BE)
;   [rdi+16]  parent_hash[32] (hdr[12..44])
;   [rdi+48]  tx_hash[32]     (hdr[44..76])
;   [rdi+80]  account_hash[32](hdr[76..108])
;   [rdi+112] u32 close_time  (LE, from hdr[112..116] BE)
; ----------------------------------------------------------------------------
xrpl_parse_header:
    push rdi
    push rsi
    ; ledger_seq (hdr[0..4] BE)
    mov eax, [rsi + 0]
    bswap eax
    mov [rdi + 0], eax
    mov dword [rdi + 4], 0
    ; total_coins (hdr[4..12] BE)
    mov rax, [rsi + 4]
    bswap rax
    mov [rdi + 8], rax
    ; close_time (hdr[112..116] BE)
    mov eax, [rsi + 112]
    bswap eax
    mov [rdi + 112], eax
    ; Copy parent_hash + tx_hash + account_hash (96 consecutive bytes: hdr[12..108])
    lea rdi, [rdi + 16]
    lea rsi, [rsi + 12]
    mov ecx, 12                     ; 12 * 8 = 96 bytes
    rep movsq
    pop rsi
    pop rdi
    ret

; ----------------------------------------------------------------------------
; xrpl_verify_shamap_leaf_proof(rdi=root32, rsi=key32, rdx=leaf_payload,
;     rcx=leaf_len, r8=inner_nodes_512_ptr, r9=inner_count) -> rax (1/0)
; ----------------------------------------------------------------------------
xrpl_verify_shamap_leaf_proof:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    ; Stack frame:
    ;   [rsp+0]   sha_ctx  (200 bytes -> 208)
    ;   [rsp+208] digest64 (64 bytes; cur = first 32 bytes)
    ; Total = 272 bytes (+ 8 alignment = 280; 6 pushes + ret = 56B -> 56+280 = 336 = 21*16)
    sub rsp, 280
    mov r12, rdi                    ; root32
    mov r13, rsi                    ; key32
    mov r14, r8                     ; inner_nodes_512_ptr
    mov r15, r9                     ; inner_count
    mov rbx, rdx                    ; leaf_payload
    mov rbp, rcx                    ; leaf_len

    ; Sanity check inner_count <= 64
    cmp r15, 64
    ja .invalid

    ; 1. Compute leaf hash: cur = SHA-512-Half("MLN\0" || leaf_payload || key32)
    lea rdi, [rsp + 0]
    call sha512_init
    lea rdi, [rsp + 0]
    lea rsi, [xrpl_pfx_mln]
    mov edx, 4
    call sha512_update
    lea rdi, [rsp + 0]
    mov rsi, rbx
    mov rdx, rbp
    call sha512_update
    lea rdi, [rsp + 0]
    mov rsi, r13
    mov edx, 32
    call sha512_update
    lea rdi, [rsp + 0]
    lea rsi, [rsp + 208]
    call sha512_final

    ; 2. Walk depth from inner_count - 1 down to 0
    mov rbx, r15
    dec rbx                         ; depth = inner_count - 1
    js .check_root                  ; if inner_count == 0, compare cur == root32
.walk_loop:
    ; branch = (key32[depth >> 1] >> ((1 - (depth & 1)) * 4)) & 0xF
    mov rax, rbx
    shr rax, 1
    movzx eax, byte [r13 + rax]
    test bl, 1
    jnz .low_nibble
    shr eax, 4
.low_nibble:
    and eax, 0x0F                   ; eax = branch (0..15)

    ; inner_node = inner_nodes_512_ptr + depth * 512
    mov rbp, rbx
    shl rbp, 9
    add rbp, r14                    ; rbp = inner_node

    ; Compare inner_node[branch*32 .. (branch+1)*32] == cur ([rsp+208])
    shl eax, 5                      ; branch * 32
    lea rsi, [rbp + rax]
    lea rdi, [rsp + 208]
    mov rax, [rsi + 0]
    xor rax, [rdi + 0]
    mov rcx, [rsi + 8]
    xor rcx, [rdi + 8]
    or  rax, rcx
    mov rcx, [rsi + 16]
    xor rcx, [rdi + 16]
    or  rax, rcx
    mov rcx, [rsi + 24]
    xor rcx, [rdi + 24]
    or  rax, rcx
    jnz .invalid

    ; cur = SHA-512-Half("MIN\0" || inner_node[0..512])
    lea rdi, [rsp + 0]
    call sha512_init
    lea rdi, [rsp + 0]
    lea rsi, [xrpl_pfx_min]
    mov edx, 4
    call sha512_update
    lea rdi, [rsp + 0]
    mov rsi, rbp
    mov edx, 512
    call sha512_update
    lea rdi, [rsp + 0]
    lea rsi, [rsp + 208]
    call sha512_final

    dec rbx
    jns .walk_loop

.check_root:
    ; Compare cur ([rsp+208]) == root32 (r12)
    lea rdi, [rsp + 208]
    mov rax, [r12 + 0]
    xor rax, [rdi + 0]
    mov rcx, [r12 + 8]
    xor rcx, [rdi + 8]
    or  rax, rcx
    mov rcx, [r12 + 16]
    xor rcx, [rdi + 16]
    or  rax, rcx
    mov rcx, [r12 + 24]
    xor rcx, [rdi + 24]
    or  rax, rcx
    sete al
    movzx eax, al
    jmp .done

.invalid:
    xor eax, eax
.done:
    add rsp, 280
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; xrpl_parse_account_root(rsi=sle, rdx=len, rdi=out_acct_info) -> rax (0=ok)
;   [rdi+0]  u64 Balance    (type=6, field=1, XRP drops)
;   [rdi+8]  u32 Sequence   (type=2, field=4)
;   [rdi+12] u32 OwnerCount (type=2, field=22)
;   [rdi+16] u32 Flags      (type=2, field=2)
; ----------------------------------------------------------------------------
xrpl_parse_account_root:
    push rbx
    ; Zero output struct (20 bytes)
    xor eax, eax
    mov [rdi + 0],  rax
    mov [rdi + 8],  rax
    mov [rdi + 16], eax

    lea r8, [rsi + rdx]             ; r8 = end pointer

.scan_loop:
    cmp rsi, r8
    jae .done
    ; Parse 1/2/3-byte XRPL field header
    movzx eax, byte [rsi]
    inc rsi
    mov ecx, eax
    shr ecx, 4                      ; ecx = type_code
    and eax, 0x0F                   ; eax = field_code
    test ecx, ecx
    jnz .have_type
    cmp rsi, r8
    jae .done
    movzx ecx, byte [rsi]
    inc rsi
.have_type:
    test eax, eax
    jnz .have_field
    cmp rsi, r8
    jae .done
    movzx eax, byte [rsi]
    inc rsi
.have_field:
    ; Dispatch by type_code (ecx), field_code (eax)
    cmp ecx, 1                      ; UInt16 = 2 bytes
    je .t_u16
    cmp ecx, 2                      ; UInt32 = 4 bytes
    je .t_u32
    cmp ecx, 3                      ; UInt64 = 8 bytes
    je .t_u64
    cmp ecx, 4                      ; Hash128 = 16 bytes
    je .t_h128
    cmp ecx, 5                      ; Hash256 = 32 bytes
    je .t_h256
    cmp ecx, 6                      ; Amount = 8 (XRP) or 48 (IOU) bytes
    je .t_amount
    cmp ecx, 7                      ; Blob (VL)
    je .t_vl
    cmp ecx, 8                      ; AccountID (VL, typically 1+20)
    je .t_vl
    cmp ecx, 14                     ; STObject / End-of-object marker (0 bytes)
    je .scan_loop
    cmp ecx, 15                     ; STArray / End-of-array marker (0 bytes)
    je .scan_loop
    cmp ecx, 16                     ; UInt8 = 1 byte
    je .t_u8
    cmp ecx, 17                     ; Hash160 = 20 bytes
    je .t_h160
    jmp .done                       ; unknown type -> stop safely

.t_u8:
    add rsi, 1
    jmp .scan_loop

.t_u16:
    add rsi, 2
    jmp .scan_loop

.t_u32:
    lea r9, [rsi + 4]
    cmp r9, r8
    ja .done
    mov ebx, [rsi]
    bswap ebx
    cmp eax, 2                      ; Flags
    je .store_flags
    cmp eax, 4                      ; Sequence
    je .store_seq
    cmp eax, 22                     ; OwnerCount
    je .store_owner
    jmp .u32_next
.store_flags:
    mov [rdi + 16], ebx
    jmp .u32_next
.store_seq:
    mov [rdi + 8], ebx
    jmp .u32_next
.store_owner:
    mov [rdi + 12], ebx
.u32_next:
    mov rsi, r9
    jmp .scan_loop

.t_u64:
    add rsi, 8
    jmp .scan_loop

.t_h128:
    add rsi, 16
    jmp .scan_loop

.t_h160:
    add rsi, 20
    jmp .scan_loop

.t_h256:
    add rsi, 32
    jmp .scan_loop

.t_amount:
    cmp rsi, r8
    jae .done
    movzx ebx, byte [rsi]
    test bl, 0x80                   ; bit 63 == 0 -> XRP (8B), 1 -> IOU (48B)
    jnz .t_amount_iou
    lea r9, [rsi + 8]
    cmp r9, r8
    ja .done
    cmp eax, 1                      ; Balance (field=1)
    jne .t_amount_xrp_next
    mov rbx, [rsi]
    bswap rbx
    bt  rbx, 62                     ; XRP drops must have bit 62 == 1 (positive)
    jnc .t_amount_xrp_next
    mov rcx, 0x3FFFFFFFFFFFFFFF
    and rbx, rcx
    mov [rdi + 0], rbx
.t_amount_xrp_next:
    mov rsi, r9
    jmp .scan_loop
.t_amount_iou:
    add rsi, 48
    jmp .scan_loop

.t_vl:
    cmp rsi, r8
    jae .done
    movzx ebx, byte [rsi]
    inc rsi
    cmp ebx, 192
    jbe .vl_skip
    cmp ebx, 240
    jbe .vl_2byte
    cmp ebx, 254
    jbe .vl_3byte
    jmp .done                       ; invalid VL prefix 255
.vl_2byte:
    cmp rsi, r8
    jae .done
    sub ebx, 193
    shl ebx, 8
    movzx ecx, byte [rsi]
    inc rsi
    lea ebx, [rbx + rcx + 193]
    jmp .vl_skip
.vl_3byte:
    lea r9, [rsi + 2]
    cmp r9, r8
    ja .done
    sub ebx, 241
    shl ebx, 16
    movzx ecx, byte [rsi]
    shl ecx, 8
    add ebx, ecx
    movzx ecx, byte [rsi + 1]
    add rsi, 2
    lea ebx, [rbx + rcx + 12481]
.vl_skip:
    add rsi, rbx
    jmp .scan_loop

.done:
    xor eax, eax
    pop rbx
    ret

; ----------------------------------------------------------------------------
; XRPL Hash Prefixes
; ----------------------------------------------------------------------------
section .rodata
xrpl_pfx_mln: db "MLN", 0           ; HashPrefix::leafNode (account state)
xrpl_pfx_min: db "MIN", 0           ; HashPrefix::innerNode
