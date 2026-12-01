; ============================================================================
; sha512.asm — Pure x86-64 FIPS 180-4 SHA-512 & XRPL SHA-512-Half
;
; Context layout (200 bytes):
;   [ctx +   0 ..  63] : H[0..7] (8 x u64)
;   [ctx +  64 ..  71] : total_len (u64, bytes)
;   [ctx +  72 .. 199] : buf[128] (partial block buffer)
;
; Exported functions (System V AMD64 ABI):
;   sha512_init(rdi = ctx)
;   sha512_update(rdi = ctx, rsi = data, rdx = len)
;   sha512_final(rdi = ctx, rsi = out_64)
;   sha512_hash(rdi = out_64, rsi = msg, rdx = len)
;   sha512_half(rdi = out_32, rsi = msg, rdx = len)
;   sha512_hash_2(rdi = out_64, rsi = p1, rdx = l1, rcx = p2, r8 = l2)
; ============================================================================

section .text
bits 64

; ----------------------------------------------------------------------------
; sha512_compress(rdi = state_ptr, rsi = block_128_ptr)
; Compresses a single 128-byte big-endian block into H[0..7].
; ----------------------------------------------------------------------------
sha512_compress:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 656                    ; 640 bytes W[80] + 8 bytes state_ptr + 8 pad

    mov [rsp + 640], rdi

    ; Load W[0..15] from big-endian block
    xor ecx, ecx
.load_w:
    mov rax, [rsi + rcx*8]
    bswap rax
    mov [rsp + rcx*8], rax
    inc ecx
    cmp ecx, 16
    jb .load_w

    ; Expand W[16..79]
.expand_w:
    ; s0 = ror64(W[i-15], 1) ^ ror64(W[i-15], 8) ^ (W[i-15] >> 7)
    mov rax, [rsp + rcx*8 - 15*8]
    mov rdx, rax
    mov r8,  rax
    ror rax, 1
    ror rdx, 8
    shr r8,  7
    xor rax, rdx
    xor rax, r8

    ; s1 = ror64(W[i-2], 19) ^ ror64(W[i-2], 61) ^ (W[i-2] >> 6)
    mov rdx, [rsp + rcx*8 - 2*8]
    mov r8,  rdx
    mov r9,  rdx
    ror rdx, 19
    ror r8,  61
    shr r9,  6
    xor rdx, r8
    xor rdx, r9

    add rax, [rsp + rcx*8 - 16*8]
    add rax, [rsp + rcx*8 - 7*8]
    add rax, rdx
    mov [rsp + rcx*8], rax
    inc ecx
    cmp ecx, 80
    jb .expand_w

    ; Load working variables a..h into r8..r15
    mov r8,  [rdi +  0]
    mov r9,  [rdi +  8]
    mov r10, [rdi + 16]
    mov r11, [rdi + 24]
    mov r12, [rdi + 32]
    mov r13, [rdi + 40]
    mov r14, [rdi + 48]
    mov r15, [rdi + 56]

    lea rbx, [rel sha512_K]
    xor ecx, ecx

.round:
    ; S1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41)
    mov rax, r12
    mov rdx, r12
    mov rsi, r12
    ror rax, 14
    ror rdx, 18
    ror rsi, 41
    xor rax, rdx
    xor rax, rsi

    ; ch = ((f ^ g) & e) ^ g
    mov rdx, r13
    xor rdx, r14
    and rdx, r12
    xor rdx, r14

    ; temp1 (rdi) = h + S1 + ch + K[i] + W[i]
    lea rdi, [r15 + rax]
    add rdi, rdx
    add rdi, [rbx + rcx*8]
    add rdi, [rsp + rcx*8]

    ; S0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39)
    mov rax, r8
    mov rdx, r8
    mov rsi, r8
    ror rax, 28
    ror rdx, 34
    ror rsi, 39
    xor rax, rdx
    xor rax, rsi

    ; maj = (a & (b | c)) | (b & c)
    mov rdx, r9
    or  rdx, r10
    and rdx, r8
    mov rsi, r9
    and rsi, r10
    or  rdx, rsi

    ; temp2 (rax) = S0 + maj
    add rax, rdx

    ; Rotate working variables
    mov r15, r14                    ; h = g
    mov r14, r13                    ; g = f
    mov r13, r12                    ; f = e
    lea r12, [r11 + rdi]            ; e = d + temp1
    mov r11, r10                    ; d = c
    mov r10, r9                     ; c = b
    mov r9,  r8                     ; b = a
    lea r8,  [rdi + rax]            ; a = temp1 + temp2

    inc ecx
    cmp ecx, 80
    jb .round

    ; Accumulate into state H[0..7]
    mov rdi, [rsp + 640]
    add [rdi +  0], r8
    add [rdi +  8], r9
    add [rdi + 16], r10
    add [rdi + 24], r11
    add [rdi + 32], r12
    add [rdi + 40], r13
    add [rdi + 48], r14
    add [rdi + 56], r15

    add rsp, 656
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; sha512_init(rdi = ctx)
; ----------------------------------------------------------------------------
sha512_init:
    lea rsi, [rel sha512_IV]
    mov rcx, 8
    push rdi
    rep movsq
    pop rdi
    mov qword [rdi + 64], 0         ; total_len = 0
    ret

; ----------------------------------------------------------------------------
; sha512_update(rdi = ctx, rsi = data, rdx = len)
; ----------------------------------------------------------------------------
sha512_update:
    test rdx, rdx
    jz .ret_early

    push rbx
    push r12
    push r13
    push r14

    mov rbx, rdi                    ; rbx = ctx
    mov r12, rsi                    ; r12 = data
    mov r13, rdx                    ; r13 = len

    mov r14, [rbx + 64]             ; old total_len
    add [rbx + 64], r13             ; total_len += len
    and r14, 127                    ; r14 = current buf idx (0..127)

    ; Fill partial buffer if non-empty
    test r14, r14
    jz .full_blocks

    mov rcx, 128
    sub rcx, r14                    ; space left in buf
    cmp r13, rcx
    cmovb rcx, r13                  ; take = min(len, space)

    lea rdi, [rbx + 72 + r14]
    mov rsi, r12
    add r12, rcx
    sub r13, rcx
    add r14, rcx
    rep movsb

    cmp r14, 128
    jb .done                        ; partial block not yet full

    mov rdi, rbx
    lea rsi, [rbx + 72]
    call sha512_compress

.full_blocks:
    cmp r13, 128
    jb .tail

    mov rdi, rbx
    mov rsi, r12
    call sha512_compress
    add r12, 128
    sub r13, 128
    jmp .full_blocks

.tail:
    test r13, r13
    jz .done
    lea rdi, [rbx + 72]
    mov rsi, r12
    mov rcx, r13
    rep movsb

.done:
    pop r14
    pop r13
    pop r12
    pop rbx
.ret_early:
    ret

; ----------------------------------------------------------------------------
; sha512_final(rdi = ctx, rsi = out_64)
; ----------------------------------------------------------------------------
sha512_final:
    push rbx
    push r12
    push r13

    mov rbx, rdi                    ; rbx = ctx
    mov r12, rsi                    ; r12 = out_64

    mov r13, [rbx + 64]             ; total_len
    mov rax, r13
    and eax, 127                    ; idx = total_len & 127

    ; Append 0x80
    mov byte [rbx + 72 + rax], 0x80
    inc eax

    ; If idx > 112, zero remainder of block, compress, and start fresh block
    cmp eax, 112
    jbe .pad_zero

    mov ecx, 128
    sub ecx, eax
    lea rdi, [rbx + 72 + rax]
    xor eax, eax
    rep stosb

    mov rdi, rbx
    lea rsi, [rbx + 72]
    call sha512_compress
    xor eax, eax                    ; idx = 0

.pad_zero:
    mov ecx, 112
    sub ecx, eax
    lea rdi, [rbx + 72 + rax]
    xor eax, eax
    rep stosb

    ; Append 128-bit big-endian bit length (total_len * 8)
    mov rax, r13
    shr rax, 61                     ; high 64 bits
    bswap rax
    mov [rbx + 72 + 112], rax

    mov rax, r13
    shl rax, 3                      ; low 64 bits
    bswap rax
    mov [rbx + 72 + 120], rax

    mov rdi, rbx
    lea rsi, [rbx + 72]
    call sha512_compress

    ; Emit 64-byte big-endian digest
    xor ecx, ecx
.emit:
    mov rax, [rbx + rcx*8]
    bswap rax
    mov [r12 + rcx*8], rax
    inc ecx
    cmp ecx, 8
    jb .emit

    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; sha512_hash(rdi = out_64, rsi = msg, rdx = len)
; ----------------------------------------------------------------------------
sha512_hash:
    push rbx
    push r12
    push r13
    sub rsp, 208                    ; 200-byte ctx + 8-byte alignment

    mov rbx, rdi                    ; out_64
    mov r12, rsi                    ; msg
    mov r13, rdx                    ; len

    mov rdi, rsp
    call sha512_init

    mov rdi, rsp
    mov rsi, r12
    mov rdx, r13
    call sha512_update

    mov rdi, rsp
    mov rsi, rbx
    call sha512_final

    add rsp, 208
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; sha512_half(rdi = out_32, rsi = msg, rdx = len)
; XRPL canonical SHA-512-Half (first 32 bytes of SHA-512).
; ----------------------------------------------------------------------------
sha512_half:
    push rbx
    sub rsp, 64                     ; 64-byte digest buffer

    mov rbx, rdi                    ; out_32
    mov rdi, rsp
    call sha512_hash

    mov rax, [rsp +  0]
    mov [rbx +  0], rax
    mov rax, [rsp +  8]
    mov [rbx +  8], rax
    mov rax, [rsp + 16]
    mov [rbx + 16], rax
    mov rax, [rsp + 24]
    mov [rbx + 24], rax

    add rsp, 64
    pop rbx
    ret

; ----------------------------------------------------------------------------
; sha512_hash_2(rdi = out_64, rsi = p1, rdx = l1, rcx = p2, r8 = l2)
; Convenience two-part SHA-512(p1 || p2).
; ----------------------------------------------------------------------------
sha512_hash_2:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 208

    mov rbx, rdi                    ; out_64
    mov r12, rsi                    ; p1
    mov r13, rdx                    ; l1
    mov r14, rcx                    ; p2
    mov r15, r8                     ; l2

    mov rdi, rsp
    call sha512_init

    mov rdi, rsp
    mov rsi, r12
    mov rdx, r13
    call sha512_update

    mov rdi, rsp
    mov rsi, r14
    mov rdx, r15
    call sha512_update

    mov rdi, rsp
    mov rsi, rbx
    call sha512_final

    add rsp, 208
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

section .rodata
align 8
sha512_IV:
    dq 0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1
    dq 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179

sha512_K:
    dq 0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc
    dq 0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118
    dq 0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2
    dq 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694
    dq 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65
    dq 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5
    dq 0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4
    dq 0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70
    dq 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df
    dq 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b
    dq 0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30
    dq 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8
    dq 0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8
    dq 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3
    dq 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec
    dq 0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b
    dq 0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178
    dq 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b
    dq 0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c
    dq 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817
