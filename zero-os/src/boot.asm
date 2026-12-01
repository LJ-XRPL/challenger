; ============================================================================
; boot.asm — Multiboot1 (32-bit entry) -> Identity 2 MiB Paging -> 64-bit Long Mode
; ============================================================================

section .multiboot
align 4
    dd 0x1BADB002                   ; Multiboot1 magic
    dd 0x00000003                   ; flags: page-align + meminfo
    dd -(0x1BADB002 + 0x00000003)   ; checksum

section .text
bits 32
global _start
_start:
    cli
    mov esp, stack_top

    ; Record boot TSC (64-bit in edx:eax)
    rdtsc
    mov [boot_tsc_lo], eax
    mov [boot_tsc_hi], edx

    ; Zero page tables (4 * 4096 = 16 KiB)
    mov edi, pml4_table
    xor eax, eax
    mov ecx, 4096
    rep stosd

    ; PML4[0] -> PDPT (present + writable)
    mov eax, pdpt_table
    or  eax, 0x03
    mov [pml4_table], eax

    ; PDPT[0] -> PD0 (0..1 GiB, 512 * 2 MiB pages)
    mov eax, pd0_table
    or  eax, 0x03
    mov [pdpt_table], eax

    ; Map 0..1 GiB using 2 MiB pages (present + writable + PS)
    mov edi, pd0_table
    mov eax, 0x00000083             ; base=0, P=1, W=1, PS=1
    mov ecx, 512
.map_pd0:
    mov [edi], eax
    mov dword [edi + 4], 0
    add eax, 0x00200000
    add edi, 8
    dec ecx
    jnz .map_pd0

    ; Load CR3 with PML4
    mov eax, pml4_table
    mov cr3, eax

    ; Enable PAE (CR4.PAE = bit 5) + OSFXSR/OSXMMEXCPT (SSE)
    mov eax, cr4
    or  eax, (1 << 5) | (1 << 9) | (1 << 10)
    mov cr4, eax

    ; Enable Long Mode in IA32_EFER MSR (0xC0000080, bit 8 = LME)
    mov ecx, 0xC0000080
    rdmsr
    or  eax, (1 << 8)
    wrmsr

    ; Enable Paging (CR0.PG = bit 31, PE = bit 0) and clear EM (bit 2), set MP (bit 1)
    mov eax, cr0
    and eax, ~(1 << 2)
    or  eax, (1 << 31) | (1 << 1) | (1 << 0)
    mov cr0, eax

    ; Load 64-bit GDT and far-jump to Long Mode
    lgdt [gdt64_ptr]
    jmp 0x08:long_mode_entry

bits 64
long_mode_entry:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    mov esp, stack_top
    and rsp, -16

    ; Save boot TSC as 64-bit
    mov eax, [boot_tsc_lo]
    mov edx, [boot_tsc_hi]
    shl rdx, 32
    or  rax, rdx
    mov [boot_tsc], rax

    call kernel_main

.halt:
    hlt
    jmp .halt

section .rodata
align 16
gdt64:
    dq 0x0000000000000000           ; 0x00: null
    dq 0x00AF9A000000FFFF           ; 0x08: 64-bit code (L=1, P=1, DPL=0, R=1)
    dq 0x00AF92000000FFFF           ; 0x10: 64-bit data (P=1, DPL=0, W=1)
gdt64_ptr:
    dw gdt64_ptr - gdt64 - 1
    dd gdt64, 0

section .bss
align 4096
pml4_table: resb 4096
pdpt_table: resb 4096
pd0_table:  resb 4096
align 16
stack_bottom: resb 65536
stack_top:
boot_tsc_lo: resd 1
boot_tsc_hi: resd 1
boot_tsc:    resq 1
