; ============================================================================
; ed25519.asm — Pure x86-64 Ed25519 Signature Verification (RFC 8032)
; Exports:
;   ed25519_verify(rdi=sig_64, rsi=pk_32, rdx=msg_ptr, rcx=msg_len) -> rax (1/0)
; ============================================================================

section .text
bits 64

; ----------------------------------------------------------------------------
; Field arithmetic in GF(2^255 - 19), 4x64-bit unsigned LE limbs
; Note: 2^256 == 38 (mod p). All ops allow dst to alias inputs.
; ----------------------------------------------------------------------------

; fe_reduce(rdi=a): canonicalize 256-bit a in-place into [0, p)
fe_reduce:
    mov r8,  [rdi + 0]
    mov r9,  [rdi + 8]
    mov r10, [rdi + 16]
    mov r11, [rdi + 24]
    ; Fold bit 255: c = r11 >> 63, r11 &= 0x7FFF..., a += c * 19
    mov rax, r11
    shr rax, 63
    mov rcx, 0x7FFFFFFFFFFFFFFF
    and r11, rcx
    imul rax, rax, 19
    add r8,  rax
    adc r9,  0
    adc r10, 0
    adc r11, 0
    ; Conditional subtract p: compute t = a + 19; if bit 255 of t is set, a = t & (2^255-1)
    mov rax, r8
    mov rdx, r9
    mov rsi, r10
    mov rcx, r11
    add rax, 19
    adc rdx, 0
    adc rsi, 0
    adc rcx, 0
    bt  rcx, 63
    jnc .done
    mov r8,  rax
    mov r9,  rdx
    mov r10, rsi
    mov r11, rcx
    mov rcx, 0x7FFFFFFFFFFFFFFF
    and r11, rcx
.done:
    mov [rdi + 0],  r8
    mov [rdi + 8],  r9
    mov [rdi + 16], r10
    mov [rdi + 24], r11
    ret

; fe_add(rdi=dst, rsi=a, rdx=b)
fe_add:
    mov r8,  [rsi + 0]
    mov r9,  [rsi + 8]
    mov r10, [rsi + 16]
    mov r11, [rsi + 24]
    xor ecx, ecx
    add r8,  [rdx + 0]
    adc r9,  [rdx + 8]
    adc r10, [rdx + 16]
    adc r11, [rdx + 24]
    adc rcx, 0
    imul rcx, rcx, 38
    add r8,  rcx
    adc r9,  0
    adc r10, 0
    adc r11, 0
    sbb rcx, rcx
    and rcx, 38
    add r8,  rcx
    mov [rdi + 0],  r8
    mov [rdi + 8],  r9
    mov [rdi + 16], r10
    mov [rdi + 24], r11
    ret

; fe_sub(rdi=dst, rsi=a, rdx=b)
fe_sub:
    mov r8,  [rsi + 0]
    mov r9,  [rsi + 8]
    mov r10, [rsi + 16]
    mov r11, [rsi + 24]
    sub r8,  [rdx + 0]
    sbb r9,  [rdx + 8]
    sbb r10, [rdx + 16]
    sbb r11, [rdx + 24]
    sbb rcx, rcx
    and rcx, 38
    sub r8,  rcx
    sbb r9,  0
    sbb r10, 0
    sbb r11, 0
    sbb rcx, rcx
    and rcx, 38
    sub r8,  rcx
    mov [rdi + 0],  r8
    mov [rdi + 8],  r9
    mov [rdi + 16], r10
    mov [rdi + 24], r11
    ret

; fe_mul(rdi=dst, rsi=a, rdx=b)
fe_mul:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 64
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    ; Zero 8-limb product t[0..7] on stack
    xor eax, eax
    mov [rsp + 0],  rax
    mov [rsp + 8],  rax
    mov [rsp + 16], rax
    mov [rsp + 24], rax
    mov [rsp + 32], rax
    mov [rsp + 40], rax
    mov [rsp + 48], rax
    mov [rsp + 56], rax
    ; 4x4 schoolbook multiply
    xor r8d, r8d                    ; i = 0..3
.outer:
    mov rbx, [r13 + r8*8]           ; a[i]
    xor ecx, ecx                    ; carry
    xor r9d, r9d                    ; j = 0..3
.inner:
    mov rax, [r14 + r9*8]           ; b[j]
    mul rbx                         ; rdx:rax = a[i] * b[j]
    add rax, rcx
    adc rdx, 0
    lea r10, [r8 + r9]
    add rax, [rsp + r10*8]
    adc rdx, 0
    mov [rsp + r10*8], rax
    mov rcx, rdx
    inc r9
    cmp r9, 4
    jb .inner
    mov [rsp + r8*8 + 32], rcx
    inc r8
    cmp r8, 4
    jb .outer
    ; Reduce t[4..7] * 38 into t[0..3]
    mov r8,  [rsp + 0]
    mov r9,  [rsp + 8]
    mov r10, [rsp + 16]
    mov r11, [rsp + 24]
    mov rbx, 38
    mov rax, [rsp + 32]
    mul rbx
    add r8,  rax
    adc rdx, 0
    mov rcx, rdx
    mov rax, [rsp + 40]
    mul rbx
    add rax, rcx
    adc rdx, 0
    add r9,  rax
    adc rdx, 0
    mov rcx, rdx
    mov rax, [rsp + 48]
    mul rbx
    add rax, rcx
    adc rdx, 0
    add r10, rax
    adc rdx, 0
    mov rcx, rdx
    mov rax, [rsp + 56]
    mul rbx
    add rax, rcx
    adc rdx, 0
    add r11, rax
    adc rdx, 0
    imul rdx, rdx, 38
    add r8,  rdx
    adc r9,  0
    adc r10, 0
    adc r11, 0
    sbb rcx, rcx
    and rcx, 38
    add r8,  rcx
    mov [r12 + 0],  r8
    mov [r12 + 8],  r9
    mov [r12 + 16], r10
    mov [r12 + 24], r11
    add rsp, 64
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; fe_sq(rdi=dst, rsi=a)
fe_sq:
    mov rdx, rsi
    jmp fe_mul

; fe_sq_n(rdi=dst, rsi=src, rcx=count): dst = src^(2^count)
fe_sq_n:
    push rbx
    push r12
    mov r12, rdi
    mov rbx, rcx
    mov rdx, rsi
    call fe_mul                     ; first squaring: dst = src^2
    dec rbx
.loop:
    test rbx, rbx
    jz .done
    mov rdi, r12
    mov rsi, r12
    mov rdx, r12
    call fe_mul
    dec rbx
    jmp .loop
.done:
    pop r12
    pop rbx
    ret

; fe_eq(rdi=a, rsi=b) -> rax=1 if equal (both must be reduced), 0 otherwise
fe_eq:
    mov rax, [rdi + 0]
    xor rax, [rsi + 0]
    mov rcx, [rdi + 8]
    xor rcx, [rsi + 8]
    or  rax, rcx
    mov rcx, [rdi + 16]
    xor rcx, [rsi + 16]
    or  rax, rcx
    mov rcx, [rdi + 24]
    xor rcx, [rsi + 24]
    or  rax, rcx
    sete al
    movzx eax, al
    ret

; fe_pow22523(rdi=out, rsi=z): out = z^(2^252 - 3) mod p
fe_pow22523:
    push rbx
    push r12
    push r13
    sub rsp, 224                    ; 7 temps of 32 bytes: t0..t6
    ; Stack layout:
    ;   [rsp+0]   t0 (x2 / x11 / x_10_0)
    ;   [rsp+32]  t1 (x9 / x_5_0 / x_50_0)
    ;   [rsp+64]  t2 (x22 / x_20_0 / x_200_0)
    ;   [rsp+96]  t3 (tmp)
    ;   [rsp+128] t4 (x_10_0 saved)
    ;   [rsp+160] t5 (x_50_0 saved)
    ;   [rsp+192] t6 (z copy)
    mov r12, rdi
    ; Copy z into t6 in case out == z
    mov rax, [rsi + 0]
    mov [rsp + 192], rax
    mov rax, [rsi + 8]
    mov [rsp + 200], rax
    mov rax, [rsi + 16]
    mov [rsp + 208], rax
    mov rax, [rsi + 24]
    mov [rsp + 216], rax

    ; t0 = z^2
    lea rdi, [rsp + 0]
    lea rsi, [rsp + 192]
    call fe_sq
    ; t1 = z^8 = sq_n(t0, 2)
    lea rdi, [rsp + 32]
    lea rsi, [rsp + 0]
    mov ecx, 2
    call fe_sq_n
    ; t1 = z^9 = t1 * z
    lea rdi, [rsp + 32]
    lea rsi, [rsp + 32]
    lea rdx, [rsp + 192]
    call fe_mul
    ; t0 = z^11 = t1 * t0
    lea rdi, [rsp + 0]
    lea rsi, [rsp + 32]
    lea rdx, [rsp + 0]
    call fe_mul
    ; t2 = z^22 = t0^2
    lea rdi, [rsp + 64]
    lea rsi, [rsp + 0]
    call fe_sq
    ; t1 = z^(2^5 - 1) = t2 * t1
    lea rdi, [rsp + 32]
    lea rsi, [rsp + 64]
    lea rdx, [rsp + 32]
    call fe_mul
    ; t4 = z^(2^10 - 1) = sq_n(t1, 5) * t1
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 32]
    mov ecx, 5
    call fe_sq_n
    lea rdi, [rsp + 128]
    lea rsi, [rsp + 96]
    lea rdx, [rsp + 32]
    call fe_mul
    ; t2 = z^(2^20 - 1) = sq_n(t4, 10) * t4
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 128]
    mov ecx, 10
    call fe_sq_n
    lea rdi, [rsp + 64]
    lea rsi, [rsp + 96]
    lea rdx, [rsp + 128]
    call fe_mul
    ; t3 = z^(2^40 - 1) = sq_n(t2, 20) * t2
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 64]
    mov ecx, 20
    call fe_sq_n
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 96]
    lea rdx, [rsp + 64]
    call fe_mul
    ; t5 = z^(2^50 - 1) = sq_n(t3, 10) * t4
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 96]
    mov ecx, 10
    call fe_sq_n
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 160]
    lea rdx, [rsp + 128]
    call fe_mul
    ; t2 = z^(2^100 - 1) = sq_n(t5, 50) * t5
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 160]
    mov ecx, 50
    call fe_sq_n
    lea rdi, [rsp + 64]
    lea rsi, [rsp + 96]
    lea rdx, [rsp + 160]
    call fe_mul
    ; t3 = z^(2^200 - 1) = sq_n(t2, 100) * t2
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 64]
    mov ecx, 100
    call fe_sq_n
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 96]
    lea rdx, [rsp + 64]
    call fe_mul
    ; t3 = z^(2^250 - 1) = sq_n(t3, 50) * t5
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 96]
    mov ecx, 50
    call fe_sq_n
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 96]
    lea rdx, [rsp + 160]
    call fe_mul
    ; out = sq_n(t3, 2) * z = z^(2^252 - 3)
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 96]
    mov ecx, 2
    call fe_sq_n
    mov rdi, r12
    lea rsi, [rsp + 96]
    lea rdx, [rsp + 192]
    call fe_mul

    add rsp, 224
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; Extended twisted Edwards coordinates ge_p3: 128 bytes (X, Y, Z, T)
; ----------------------------------------------------------------------------

; ge_frombytes(rdi=out_p3, rsi=in_32) -> rax=1 if valid, 0 if invalid
ge_frombytes:
    push rbx
    push rbp
    push r12
    push r13
    sub rsp, 288
    ; Stack layout (32 bytes each):
    ;   [rsp+0]   y
    ;   [rsp+32]  u
    ;   [rsp+64]  v
    ;   [rsp+96]  v3
    ;   [rsp+128] x
    ;   [rsp+160] tmp1
    ;   [rsp+192] tmp2
    ;   [rsp+224] zero (32 bytes of 0)
    mov r12, rdi                    ; out_p3
    ; Load y and extract sign bit x_0 into r13
    mov rax, [rsi + 0]
    mov [rsp + 0],  rax
    mov rax, [rsi + 8]
    mov [rsp + 8],  rax
    mov rax, [rsi + 16]
    mov [rsp + 16], rax
    mov rax, [rsi + 24]
    mov r13, rax
    shr r13, 63                     ; x_0 = bit 255
    mov rcx, 0x7FFFFFFFFFFFFFFF
    and rax, rcx
    mov [rsp + 24], rax

    ; Check canonical y < p: y + 19 must not set bit 255
    mov r8,  [rsp + 0]
    mov r9,  [rsp + 8]
    mov r10, [rsp + 16]
    mov r11, [rsp + 24]
    add r8,  19
    adc r9,  0
    adc r10, 0
    adc r11, 0
    bt  r11, 63
    jc  .invalid

    ; Zero [rsp+224..255]
    xor eax, eax
    mov [rsp + 224], rax
    mov [rsp + 232], rax
    mov [rsp + 240], rax
    mov [rsp + 248], rax

    ; tmp1 = y^2
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 0]
    call fe_sq
    ; u = y^2 - 1
    lea rdi, [rsp + 32]
    lea rsi, [rsp + 160]
    lea rdx, [fe_one]
    call fe_sub
    ; v = d * y^2 + 1
    lea rdi, [rsp + 64]
    lea rsi, [rsp + 160]
    lea rdx, [fe_d]
    call fe_mul
    lea rdi, [rsp + 64]
    lea rsi, [rsp + 64]
    lea rdx, [fe_one]
    call fe_add

    ; v3 = v^2 * v
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 64]
    call fe_sq
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 160]
    lea rdx, [rsp + 64]
    call fe_mul
    ; tmp1 = v7 = v3^2 * v
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 96]
    call fe_sq
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 160]
    lea rdx, [rsp + 64]
    call fe_mul
    ; tmp1 = u * v7
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 160]
    lea rdx, [rsp + 32]
    call fe_mul
    ; tmp1 = (u * v7)^((p-5)/8)
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 160]
    call fe_pow22523
    ; x = u * v3 * tmp1
    lea rdi, [rsp + 128]
    lea rsi, [rsp + 32]
    lea rdx, [rsp + 96]
    call fe_mul
    lea rdi, [rsp + 128]
    lea rsi, [rsp + 128]
    lea rdx, [rsp + 160]
    call fe_mul

    ; Check v * x^2 == u or -u
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 128]
    call fe_sq
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 160]
    lea rdx, [rsp + 64]
    call fe_mul
    lea rdi, [rsp + 160]
    call fe_reduce
    lea rdi, [rsp + 32]
    call fe_reduce

    lea rdi, [rsp + 160]
    lea rsi, [rsp + 32]
    call fe_eq
    test eax, eax
    jnz .sqrt_ok

    ; Check v * x^2 == -u
    lea rdi, [rsp + 192]
    lea rsi, [rsp + 224]
    lea rdx, [rsp + 32]
    call fe_sub
    lea rdi, [rsp + 192]
    call fe_reduce
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 192]
    call fe_eq
    test eax, eax
    jz .invalid

    ; x = x * sqrt(-1)
    lea rdi, [rsp + 128]
    lea rsi, [rsp + 128]
    lea rdx, [fe_sqrtm1]
    call fe_mul

.sqrt_ok:
    lea rdi, [rsp + 128]
    call fe_reduce
    ; RFC 8032: if x == 0 and x_0 == 1, invalid
    lea rdi, [rsp + 128]
    lea rsi, [rsp + 224]
    call fe_eq
    test eax, eax
    jz .check_sign
    test r13, r13
    jnz .invalid
    jmp .store_point

.check_sign:
    mov rax, [rsp + 128]
    and rax, 1
    cmp rax, r13
    je .store_point
    ; x = -x
    lea rdi, [rsp + 128]
    lea rsi, [rsp + 224]
    lea rdx, [rsp + 128]
    call fe_sub
    lea rdi, [rsp + 128]
    call fe_reduce

.store_point:
    ; out.X = x
    mov rax, [rsp + 128]
    mov [r12 + 0],  rax
    mov rax, [rsp + 136]
    mov [r12 + 8],  rax
    mov rax, [rsp + 144]
    mov [r12 + 16], rax
    mov rax, [rsp + 152]
    mov [r12 + 24], rax
    ; out.Y = y
    mov rax, [rsp + 0]
    mov [r12 + 32], rax
    mov rax, [rsp + 8]
    mov [r12 + 40], rax
    mov rax, [rsp + 16]
    mov [r12 + 48], rax
    mov rax, [rsp + 24]
    mov [r12 + 56], rax
    ; out.Z = 1
    mov qword [r12 + 64], 1
    xor eax, eax
    mov [r12 + 72], rax
    mov [r12 + 80], rax
    mov [r12 + 88], rax
    ; out.T = x * y
    lea rdi, [r12 + 96]
    lea rsi, [r12 + 0]
    lea rdx, [r12 + 32]
    call fe_mul
    mov eax, 1
    jmp .ret
.invalid:
    xor eax, eax
.ret:
    add rsp, 288
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ge_add(rdi=out, rsi=p1, rdx=p2): complete unified twisted Edwards addition
; Safe when out aliases p1 or p2, and when p1 == p2 (doubling).
ge_add:
    push r12
    push r13
    push r14
    sub rsp, 320                    ; 10 fe temporaries (32 bytes each)
    ; [rsp+0]   t1 = Y1 - X1
    ; [rsp+32]  t2 = Y2 - X2
    ; [rsp+64]  A  = t1 * t2
    ; [rsp+96]  B  = (Y1+X1)*(Y2+X2)
    ; [rsp+128] C  = T1 * 2d * T2
    ; [rsp+160] D  = 2 * Z1 * Z2
    ; [rsp+192] E  = B - A
    ; [rsp+224] F  = D - C
    ; [rsp+256] G  = D + C
    ; [rsp+288] H  = B + A
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx

    ; A = (Y1 - X1) * (Y2 - X2)
    lea rdi, [rsp + 0]
    lea rsi, [r13 + 32]
    lea rdx, [r13 + 0]
    call fe_sub
    lea rdi, [rsp + 32]
    lea rsi, [r14 + 32]
    lea rdx, [r14 + 0]
    call fe_sub
    lea rdi, [rsp + 64]
    lea rsi, [rsp + 0]
    lea rdx, [rsp + 32]
    call fe_mul

    ; B = (Y1 + X1) * (Y2 + X2)
    lea rdi, [rsp + 0]
    lea rsi, [r13 + 32]
    lea rdx, [r13 + 0]
    call fe_add
    lea rdi, [rsp + 32]
    lea rsi, [r14 + 32]
    lea rdx, [r14 + 0]
    call fe_add
    lea rdi, [rsp + 96]
    lea rsi, [rsp + 0]
    lea rdx, [rsp + 32]
    call fe_mul

    ; C = T1 * 2d * T2
    lea rdi, [rsp + 128]
    lea rsi, [r13 + 96]
    lea rdx, [fe_2d]
    call fe_mul
    lea rdi, [rsp + 128]
    lea rsi, [rsp + 128]
    lea rdx, [r14 + 96]
    call fe_mul

    ; D = 2 * Z1 * Z2
    lea rdi, [rsp + 160]
    lea rsi, [r13 + 64]
    lea rdx, [r14 + 64]
    call fe_mul
    lea rdi, [rsp + 160]
    lea rsi, [rsp + 160]
    lea rdx, [rsp + 160]
    call fe_add

    ; E = B - A, F = D - C, G = D + C, H = B + A
    lea rdi, [rsp + 192]
    lea rsi, [rsp + 96]
    lea rdx, [rsp + 64]
    call fe_sub
    lea rdi, [rsp + 224]
    lea rsi, [rsp + 160]
    lea rdx, [rsp + 128]
    call fe_sub
    lea rdi, [rsp + 256]
    lea rsi, [rsp + 160]
    lea rdx, [rsp + 128]
    call fe_add
    lea rdi, [rsp + 288]
    lea rsi, [rsp + 96]
    lea rdx, [rsp + 64]
    call fe_add

    ; X3 = E * F, Y3 = G * H, Z3 = F * G, T3 = E * H
    lea rdi, [r12 + 0]
    lea rsi, [rsp + 192]
    lea rdx, [rsp + 224]
    call fe_mul
    lea rdi, [r12 + 32]
    lea rsi, [rsp + 256]
    lea rdx, [rsp + 288]
    call fe_mul
    lea rdi, [r12 + 64]
    lea rsi, [rsp + 224]
    lea rdx, [rsp + 256]
    call fe_mul
    lea rdi, [r12 + 96]
    lea rsi, [rsp + 192]
    lea rdx, [rsp + 288]
    call fe_mul

    add rsp, 320
    pop r14
    pop r13
    pop r12
    ret

; ge_scalarmult(rdi=out, rsi=scalar_32, rdx=point): out = [scalar]point
ge_scalarmult:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 256                    ; [rsp+0] acc (128B), [rsp+128] base (128B)
    mov r12, rdi                    ; out
    mov r13, rsi                    ; scalar_32
    ; Copy point to [rsp+128]
    lea rdi, [rsp + 128]
    mov rsi, rdx
    mov ecx, 16
    rep movsq
    ; Init acc = neutral (0, 1, 1, 0)
    lea rdi, [rsp + 0]
    xor eax, eax
    mov ecx, 16
    rep stosq
    mov qword [rsp + 32], 1         ; Y = 1
    mov qword [rsp + 64], 1         ; Z = 1

    mov rbx, 255                    ; bit index 255 down to 0
.loop:
    ; acc = acc + acc
    lea rdi, [rsp + 0]
    lea rsi, [rsp + 0]
    lea rdx, [rsp + 0]
    call ge_add
    ; Test bit rbx of scalar_32
    bt  qword [r13], rbx
    jnc .next
    ; acc = acc + base
    lea rdi, [rsp + 0]
    lea rsi, [rsp + 0]
    lea rdx, [rsp + 128]
    call ge_add
.next:
    dec rbx
    jns .loop

    ; Copy acc to out
    mov rdi, r12
    lea rsi, [rsp + 0]
    mov ecx, 16
    rep movsq
    add rsp, 256
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; ----------------------------------------------------------------------------
; Scalar reduction mod L (L = 2^252 + 27742317777372353535851937790883648493)
; ----------------------------------------------------------------------------

; sc_reduce(rdi=out_32, rsi=in_64): out = in mod L via 512-bit shift-subtract
sc_reduce:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    lea rbp, [sc_L]
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    mov rcx, 511
.loop:
    bt  qword [rsi], rcx
    rcl r8,  1
    rcl r9,  1
    rcl r10, 1
    rcl r11, 1
    mov r12, r8
    mov r13, r9
    mov r14, r10
    mov r15, r11
    sub r12, [rbp + 0]
    sbb r13, [rbp + 8]
    sbb r14, [rbp + 16]
    sbb r15, [rbp + 24]
    jc  .no_sub
    mov r8,  r12
    mov r9,  r13
    mov r10, r14
    mov r11, r15
.no_sub:
    dec rcx
    jns .loop
    mov [rdi + 0],  r8
    mov [rdi + 8],  r9
    mov [rdi + 16], r10
    mov [rdi + 24], r11
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; ed25519_verify(rdi=sig_64, rsi=pk_32, rdx=msg_ptr, rcx=msg_len) -> rax (1/0)
; ----------------------------------------------------------------------------
ed25519_verify:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    ; Stack frame (1056 bytes, 16-byte aligned):
    ;   [rsp+0]   sha_ctx (200 bytes -> 208)
    ;   [rsp+208] h64     (64 bytes)
    ;   [rsp+272] k32     (32 bytes)
    ;   [rsp+304] pt_A    (128 bytes)
    ;   [rsp+432] pt_R    (128 bytes)
    ;   [rsp+560] pt_LHS  (128 bytes)
    ;   [rsp+688] pt_RHS  (128 bytes)
    ;   [rsp+816] tmp1    (32 bytes)
    ;   [rsp+848] tmp2    (32 bytes)
    ; Total = 880 bytes (+ 8 alignment if needed; 6 pushes = 48B + ret 8B = 56B, so sub 888 aligns to 16B)
    sub rsp, 888
    mov r12, rdi                    ; sig_64
    mov r13, rsi                    ; pk_32
    mov r14, rdx                    ; msg_ptr
    mov r15, rcx                    ; msg_len

    ; 1. Canonical S < L check (S = sig[32..64])
    lea rbx, [sc_L]
    mov rax, [r12 + 32]
    sub rax, [rbx + 0]
    mov rax, [r12 + 40]
    sbb rax, [rbx + 8]
    mov rax, [r12 + 48]
    sbb rax, [rbx + 16]
    mov rax, [r12 + 56]
    sbb rax, [rbx + 24]
    jnc .invalid                    ; S >= L -> reject

    ; 2. Decompress public key A
    lea rdi, [rsp + 304]
    mov rsi, r13
    call ge_frombytes
    test eax, eax
    jz .invalid

    ; 3. Decompress R = sig[0..32]
    lea rdi, [rsp + 432]
    mov rsi, r12
    call ge_frombytes
    test eax, eax
    jz .invalid

    ; 4. Compute h = SHA-512(R_bytes || pk_32 || msg)
    lea rdi, [rsp + 0]
    call sha512_init
    lea rdi, [rsp + 0]
    mov rsi, r12
    mov edx, 32
    call sha512_update
    lea rdi, [rsp + 0]
    mov rsi, r13
    mov edx, 32
    call sha512_update
    lea rdi, [rsp + 0]
    mov rsi, r14
    mov rdx, r15
    call sha512_update
    lea rdi, [rsp + 0]
    lea rsi, [rsp + 208]
    call sha512_final

    ; 5. k = h mod L
    lea rdi, [rsp + 272]
    lea rsi, [rsp + 208]
    call sc_reduce

    ; 6. LHS = [S]B
    lea rdi, [rsp + 560]
    lea rsi, [r12 + 32]
    lea rdx, [ge_base]
    call ge_scalarmult

    ; 7. RHS = [k]A + R
    lea rdi, [rsp + 688]
    lea rsi, [rsp + 272]
    lea rdx, [rsp + 304]
    call ge_scalarmult
    lea rdi, [rsp + 688]
    lea rsi, [rsp + 432]
    lea rdx, [rsp + 688]
    call ge_add

    ; 8. Check LHS.X * RHS.Z == RHS.X * LHS.Z (mod p)
    lea rdi, [rsp + 816]
    lea rsi, [rsp + 560]            ; LHS.X
    lea rdx, [rsp + 688 + 64]       ; RHS.Z
    call fe_mul
    lea rdi, [rsp + 816]
    call fe_reduce
    lea rdi, [rsp + 848]
    lea rsi, [rsp + 688]            ; RHS.X
    lea rdx, [rsp + 560 + 64]       ; LHS.Z
    call fe_mul
    lea rdi, [rsp + 848]
    call fe_reduce
    lea rdi, [rsp + 816]
    lea rsi, [rsp + 848]
    call fe_eq
    test eax, eax
    jz .invalid

    ; 9. Check LHS.Y * RHS.Z == RHS.Y * LHS.Z (mod p)
    lea rdi, [rsp + 816]
    lea rsi, [rsp + 560 + 32]       ; LHS.Y
    lea rdx, [rsp + 688 + 64]       ; RHS.Z
    call fe_mul
    lea rdi, [rsp + 816]
    call fe_reduce
    lea rdi, [rsp + 848]
    lea rsi, [rsp + 688 + 32]       ; RHS.Y
    lea rdx, [rsp + 560 + 64]       ; LHS.Z
    call fe_mul
    lea rdi, [rsp + 848]
    call fe_reduce
    lea rdi, [rsp + 816]
    lea rsi, [rsp + 848]
    call fe_eq
    jmp .done

.invalid:
    xor eax, eax
.done:
    add rsp, 888
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; Ed25519 constants
; ----------------------------------------------------------------------------
section .rodata
align 8
fe_one:
    dq 1, 0, 0, 0
fe_d:
    dq 0x75eb4dca135978a3, 0x00700a4d4141d8ab, 0x8cc740797779e898, 0x52036cee2b6ffe73
fe_2d:
    dq 0xebd69b9426b2f159, 0x00e0149a8283b156, 0x198e80f2eef3d130, 0x2406d9dc56dffce7
fe_sqrtm1:
    dq 0xc4ee1b274a0ea0b0, 0x2f431806ad2fe478, 0x2b4d00993dfbd7a7, 0x2b8324804fc1df0b
sc_L:
    dq 0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0x0000000000000000, 0x1000000000000000
ge_base:
    ; X
    dq 0xc9562d608f25d51a, 0x692cc7609525a7b2, 0xc0a4e231fdd6dc5c, 0x216936d3cd6e53fe
    ; Y
    dq 0x6666666666666658, 0x6666666666666666, 0x6666666666666666, 0x6666666666666666
    ; Z
    dq 1, 0, 0, 0
    ; T = X * Y mod p
    dq 0x6dde8ab3a5b7dda3, 0x20f09f80775152f5, 0x66ea4e8e64abe37d, 0x67875f0fd78b7665
