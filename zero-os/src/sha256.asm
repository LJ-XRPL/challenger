; ============================================================================
; sha256.asm — Pure x86-64 FIPS 180-4 SHA-256
;
; Exported functions (System V AMD64 ABI):
;   sha256_hash(rdi = out_32, rsi = msg, rdx = len)
; ============================================================================

section .text
bits 64

; ----------------------------------------------------------------------------
; sha256_compress(rdi = state_ptr, rsi = block_64_ptr)
; Compresses a single 64-byte big-endian block into H[0..7] (8 x u32).
; ----------------------------------------------------------------------------
sha256_compress:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 272                    ; 256 bytes W[64] + 8 bytes state_ptr + 8 pad

    mov [rsp + 256], rdi

    ; Load W[0..15] from big-endian block
    xor ecx, ecx
.load_w:
    mov eax, [rsi + rcx*4]
    bswap eax
    mov [rsp + rcx*4], eax
    inc ecx
    cmp ecx, 16
    jb .load_w

    ; Expand W[16..63]
.expand_w:
    ; s0 = ror32(W[i-15], 7) ^ ror32(W[i-15], 18) ^ (W[i-15] >> 3)
    mov eax, [rsp + rcx*4 - 15*4]
    mov edx, eax
    mov r8d, eax
    ror eax, 7
    ror edx, 18
    shr r8d, 3
    xor eax, edx
    xor eax, r8d

    ; s1 = ror32(W[i-2], 17) ^ ror32(W[i-2], 19) ^ (W[i-2] >> 10)
    mov edx, [rsp + rcx*4 - 2*4]
    mov r8d, edx
    mov r9d, edx
    ror edx, 17
    ror r8d, 19
    shr r9d, 10
    xor edx, r8d
    xor edx, r9d

    add eax, [rsp + rcx*4 - 16*4]
    add eax, [rsp + rcx*4 - 7*4]
    add eax, edx
    mov [rsp + rcx*4], eax
    inc ecx
    cmp ecx, 64
    jb .expand_w

    ; Load working variables a..h into r8d..r15d
    mov r8d,  [rdi +  0]
    mov r9d,  [rdi +  4]
    mov r10d, [rdi +  8]
    mov r11d, [rdi + 12]
    mov r12d, [rdi + 16]
    mov r13d, [rdi + 20]
    mov r14d, [rdi + 24]
    mov r15d, [rdi + 28]

    lea rbx, [rel sha256_K]
    xor ecx, ecx

.round:
    ; S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)
    mov eax, r12d
    mov edx, r12d
    mov esi, r12d
    ror eax, 6
    ror edx, 11
    ror esi, 25
    xor eax, edx
    xor eax, esi

    ; ch = ((f ^ g) & e) ^ g
    mov edx, r13d
    xor edx, r14d
    and edx, r12d
    xor edx, r14d

    ; temp1 (edi) = h + S1 + ch + K[i] + W[i]
    lea edi, [r15d + eax]
    add edi, edx
    add edi, [rbx + rcx*4]
    add edi, [rsp + rcx*4]

    ; S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)
    mov eax, r8d
    mov edx, r8d
    mov esi, r8d
    ror eax, 2
    ror edx, 13
    ror esi, 22
    xor eax, edx
    xor eax, esi

    ; maj = (a & (b | c)) | (b & c)
    mov edx, r9d
    or  edx, r10d
    and edx, r8d
    mov esi, r9d
    and esi, r10d
    or  edx, esi

    ; temp2 (eax) = S0 + maj
    add eax, edx

    ; Rotate working variables
    mov r15d, r14d                  ; h = g
    mov r14d, r13d                  ; g = f
    mov r13d, r12d                  ; f = e
    lea r12d, [r11d + edi]          ; e = d + temp1
    mov r11d, r10d                  ; d = c
    mov r10d, r9d                   ; c = b
    mov r9d,  r8d                   ; b = a
    lea r8d,  [edi + eax]           ; a = temp1 + temp2

    inc ecx
    cmp ecx, 64
    jb .round

    ; Accumulate into state H[0..7]
    mov rdi, [rsp + 256]
    add [rdi +  0], r8d
    add [rdi +  4], r9d
    add [rdi +  8], r10d
    add [rdi + 12], r11d
    add [rdi + 16], r12d
    add [rdi + 20], r13d
    add [rdi + 24], r14d
    add [rdi + 28], r15d

    add rsp, 272
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; sha256_hash(rdi = out_32, rsi = msg, rdx = len)
; ----------------------------------------------------------------------------
sha256_hash:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 104                    ; [rsp+0..31] H[8], [rsp+32..95] buf[64], +8 pad

    mov rbx, rdi                    ; rbx = out_32
    mov r12, rsi                    ; r12 = msg
    mov r13, rdx                    ; r13 = rem
    mov r14, rdx                    ; r14 = total_len

    ; Initialize H[0..7]
    lea rsi, [rel sha256_IV]
    mov rdi, rsp
    mov ecx, 8
    rep movsd

    ; Process full 64-byte blocks directly from msg
.full_blocks:
    cmp r13, 64
    jb .final_pad
    mov rdi, rsp
    mov rsi, r12
    call sha256_compress
    add r12, 64
    sub r13, 64
    jmp .full_blocks

.final_pad:
    ; Copy remaining rem (< 64) bytes into buf
    lea rdi, [rsp + 32]
    mov rsi, r12
    mov rcx, r13
    rep movsb

    ; Append 0x80
    mov byte [rsp + 32 + r13], 0x80
    inc r13

    ; If rem > 56, zero rest of block, compress, and start fresh block
    cmp r13, 56
    jbe .pad_zero

    mov ecx, 64
    sub ecx, r13d
    lea rdi, [rsp + 32 + r13]
    xor eax, eax
    rep stosb

    mov rdi, rsp
    lea rsi, [rsp + 32]
    call sha256_compress
    xor r13d, r13d

.pad_zero:
    mov ecx, 56
    sub ecx, r13d
    lea rdi, [rsp + 32 + r13]
    xor eax, eax
    rep stosb

    ; Append 64-bit big-endian bit length (total_len * 8)
    mov rax, r14
    shl rax, 3
    bswap rax
    mov [rsp + 32 + 56], rax

    mov rdi, rsp
    lea rsi, [rsp + 32]
    call sha256_compress

    ; Emit 32-byte big-endian digest
    xor ecx, ecx
.emit:
    mov eax, [rsp + rcx*4]
    bswap eax
    mov [rbx + rcx*4], eax
    inc ecx
    cmp ecx, 8
    jb .emit

    add rsp, 104
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

section .rodata
align 4
sha256_IV:
    dd 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
    dd 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19

sha256_K:
    dd 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    dd 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    dd 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    dd 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    dd 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    dd 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    dd 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    dd 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    dd 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    dd 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    dd 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    dd 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    dd 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    dd 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    dd 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    dd 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
