; ============================================================================
; console.asm — COM1 (0x3F8) Serial + VGA Text Mode (0xB8000) + Hex/Dec I/O
; ============================================================================

section .text
bits 64

COM1 equ 0x3F8
VGA_BUF equ 0xB8000

; Initialize COM1 serial (115200 8N1) and clear VGA text screen
console_init:
    mov dx, COM1 + 1
    xor al, al
    out dx, al                      ; disable interrupts
    mov dx, COM1 + 3
    mov al, 0x80
    out dx, al                      ; enable DLAB
    mov dx, COM1 + 0
    mov al, 0x01
    out dx, al                      ; divisor lo = 1 (115200 baud)
    mov dx, COM1 + 1
    xor al, al
    out dx, al                      ; divisor hi = 0
    mov dx, COM1 + 3
    mov al, 0x03
    out dx, al                      ; 8N1
    mov dx, COM1 + 2
    mov al, 0xC7
    out dx, al                      ; enable FIFO
    mov dx, COM1 + 4
    mov al, 0x0B
    out dx, al                      ; RTS/DSR set

    ; Clear VGA 80x25 buffer
    mov rdi, VGA_BUF
    mov eax, 0x0F200F20             ; white-on-black spaces
    mov ecx, 1000                   ; 2000 u16 cells = 1000 u32
    rep stosd
    mov qword [vga_pos], 0
    ret

; Write single char in AL to COM1 + VGA
putc:
    push rdx
    push rax
    cmp al, 10                      ; '\n' -> emit '\r' on serial first
    jne .serial_wait
    push rax
.cr_wait:
    mov dx, COM1 + 5
    in  al, dx
    test al, 0x20
    jz .cr_wait
    mov dx, COM1
    mov al, 13
    out dx, al
    pop rax
.serial_wait:
    push rax
.tx_loop:
    mov dx, COM1 + 5
    in  al, dx
    test al, 0x20
    jz .tx_loop
    pop rax
    mov dx, COM1
    out dx, al

    ; Mirror to VGA text buffer
    mov rdx, [vga_pos]
    cmp al, 10
    je .vga_nl
    cmp al, 13
    je .vga_done
    mov ah, 0x0A                    ; bright green on black
    mov [VGA_BUF + rdx*2], ax
    inc rdx
    jmp .vga_check_scroll
.vga_nl:
    ; advance to next 80-col row
    push rax
    mov rax, rdx
    xor rdx, rdx
    push rcx
    mov rcx, 80
    div rcx
    inc rax
    mul rcx
    mov rdx, rax
    pop rcx
    pop rax
.vga_check_scroll:
    cmp rdx, 2000
    jb .vga_store
    ; scroll up 1 line
    push rsi
    push rdi
    push rcx
    mov rsi, VGA_BUF + 160
    mov rdi, VGA_BUF
    mov ecx, 960                    ; 24*80*2 / 4
    rep movsd
    mov eax, 0x0F200F20
    mov ecx, 40
    rep stosd
    pop rcx
    pop rdi
    pop rsi
    mov rdx, 1920
.vga_store:
    mov [vga_pos], rdx
.vga_done:
    pop rax
    pop rdx
    ret

; Print NUL-terminated string in RSI
puts:
    push rax
    push rsi
.loop:
    lodsb
    test al, al
    jz .done
    call putc
    jmp .loop
.done:
    pop rsi
    pop rax
    ret

; Print RAX as unsigned decimal
print_u64:
    push rax
    push rbx
    push rcx
    push rdx
    push rdi
    sub rsp, 32
    lea rdi, [rsp + 31]
    mov byte [rdi], 0
    mov rbx, 10
    test rax, rax
    jnz .div_loop
    dec rdi
    mov byte [rdi], '0'
    jmp .emit
.div_loop:
    xor rdx, rdx
    div rbx
    add dl, '0'
    dec rdi
    mov [rdi], dl
    test rax, rax
    jnz .div_loop
.emit:
    mov rsi, rdi
    call puts
    add rsp, 32
    pop rdi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    ret

; Print RCX bytes at RSI as uppercase hex
print_hex:
    push rax
    push rbx
    push rcx
    push rsi
    lea rbx, [hex_chars]
.loop:
    test rcx, rcx
    jz .done
    movzx eax, byte [rsi]
    inc rsi
    push rax
    shr eax, 4
    mov al, [rbx + rax]
    call putc
    pop rax
    and eax, 0x0F
    mov al, [rbx + rax]
    call putc
    dec rcx
    jmp .loop
.done:
    pop rsi
    pop rcx
    pop rbx
    pop rax
    ret

; Print drops (RAX) formatted as "X.YYYYYY XRP"
print_xrp_drops:
    push rax
    push rdx
    push rcx
    mov rcx, 1000000
    xor rdx, rdx
    div rcx                         ; RAX = whole XRP, RDX = fractional drops
    call print_u64
    mov al, '.'
    call putc
    ; Print 6 zero-padded digits of RDX
    mov rax, rdx
    mov rcx, 100000
.frac_loop:
    xor rdx, rdx
    div rcx
    add al, '0'
    call putc
    mov rax, rdx
    push rax
    mov rax, rcx
    xor rdx, rdx
    mov rcx, 10
    div rcx
    mov rcx, rax
    pop rax
    test rcx, rcx
    jnz .frac_loop
    lea rsi, [str_xrp_suffix]
    call puts
    pop rcx
    pop rdx
    pop rax
    ret

; Non-blocking serial read: returns AL = char and ZF=0 if ready, else ZF=1
serial_try_getc:
    mov dx, COM1 + 5
    in  al, dx
    test al, 0x01
    jz .none
    mov dx, COM1
    in  al, dx
    or  dx, 1                       ; clear ZF
    ret
.none:
    xor eax, eax                    ; set ZF
    ret

; Utility: memcpy(rdi=dst, rsi=src, rcx=len)
memcpy:
    push rdi
    push rsi
    push rcx
    rep movsb
    pop rcx
    pop rsi
    pop rdi
    ret

; Utility: memcmp(rdi=a, rsi=b, rcx=len) -> ZF=1 if equal
memcmp:
    push rdi
    push rsi
    push rcx
    repe cmpsb
    pop rcx
    pop rsi
    pop rdi
    ret

section .rodata
hex_chars:      db "0123456789ABCDEF"
str_xrp_suffix: db " XRP", 0

section .bss
vga_pos: resq 1
