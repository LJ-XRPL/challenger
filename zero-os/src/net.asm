; ============================================================================
; net.asm — Bare-Metal PCI + Virtio-Net Legacy + ARP/IPv4/TCP/WebSocket
; ============================================================================

section .text
bits 64

PCI_CFG_ADDR        equ 0x0CF8
PCI_CFG_DATA        equ 0x0CFC
VIRTIO_PCI_ID       equ 0x10001AF4      ; Vendor 0x1AF4, Device 0x1000 (legacy net)

VIRTIO_REG_DEV_FEAT equ 0x00
VIRTIO_REG_DRV_FEAT equ 0x04
VIRTIO_REG_Q_ADDR   equ 0x08
VIRTIO_REG_Q_SIZE   equ 0x0C
VIRTIO_REG_Q_SEL    equ 0x0E
VIRTIO_REG_Q_NOTIFY equ 0x10
VIRTIO_REG_STATUS   equ 0x12
VIRTIO_REG_MAC      equ 0x14

NET_RX_BUFS         equ 16
NET_BUF_SIZE        equ 2048
NET_LOCAL_IP        equ 0x0F02000A      ; 10.0.2.15 in network byte order
NET_LOCAL_PORT_BE   equ 0x00C0          ; 49152 (0xC000) in network byte order

; ----------------------------------------------------------------------------
; Internal: PCI config 32-bit read/write (bus 0, dev in edi, reg in esi)
; ----------------------------------------------------------------------------
net_pci_read32:
    mov eax, edi
    shl eax, 11
    and esi, 0xFC
    or  eax, esi
    or  eax, 0x80000000
    mov dx, PCI_CFG_ADDR
    out dx, eax
    mov dx, PCI_CFG_DATA
    in  eax, dx
    ret

net_pci_write32:
    ; edi=dev, esi=reg, edx=val
    push rdx
    mov eax, edi
    shl eax, 11
    and esi, 0xFC
    or  eax, esi
    or  eax, 0x80000000
    mov dx, PCI_CFG_ADDR
    out dx, eax
    pop rax
    mov dx, PCI_CFG_DATA
    out dx, eax
    ret

; ----------------------------------------------------------------------------
; net_init() -> rax (1 if virtio-net found & initialized, 0 if none)
; ----------------------------------------------------------------------------
net_init:
    push rbx
    push rbp
    push r12
    push r13
    push r14

    mov byte [net_ready], 0
    mov byte [net_ws_connected], 0

    ; Scan PCI bus 0, devices 0..31 for 0x1AF4:0x1000
    xor r12d, r12d
.scan_loop:
    mov edi, r12d
    xor esi, esi
    call net_pci_read32
    cmp eax, VIRTIO_PCI_ID
    je .found
    inc r12d
    cmp r12d, 32
    jb .scan_loop
    xor eax, eax
    jmp .done

.found:
    ; Enable Bus Master (bit 2) + I/O Space (bit 0) in PCI Command (reg 0x04)
    mov edi, r12d
    mov esi, 0x04
    call net_pci_read32
    or  eax, 0x05
    mov edx, eax
    mov edi, r12d
    mov esi, 0x04
    call net_pci_write32

    ; Read BAR0 (reg 0x10) -> I/O base port
    mov edi, r12d
    mov esi, 0x10
    call net_pci_read32
    and eax, 0xFFFFFFFC
    mov [net_io_base], ax
    mov r13d, eax                       ; r13d = io_base

    ; Virtio legacy reset -> ACKNOWLEDGE -> DRIVER
    lea edx, [r13d + VIRTIO_REG_STATUS]
    xor al, al
    out dx, al
    mov al, 0x01                        ; ACKNOWLEDGE
    out dx, al
    mov al, 0x03                        ; ACKNOWLEDGE | DRIVER
    out dx, al

    ; Negotiate features: keep only VIRTIO_NET_F_MAC (bit 5 = 0x20), no MRG_RXBUF
    lea edx, [r13d + VIRTIO_REG_DEV_FEAT]
    in  eax, dx
    and eax, 0x20
    lea edx, [r13d + VIRTIO_REG_DRV_FEAT]
    out dx, eax

    ; Read 6-byte MAC address from io_base + 0x14
    xor ecx, ecx
    lea rdi, [net_mac]
.mac_loop:
    lea edx, [r13d + VIRTIO_REG_MAC]
    add edx, ecx
    in  al, dx
    mov [rdi + rcx], al
    inc ecx
    cmp ecx, 6
    jb .mac_loop

    ; Zero RX and TX virtqueue ring memory (16 KiB each)
    lea rdi, [net_rx_ring]
    xor eax, eax
    mov ecx, (16384 * 2) / 4
    rep stosd

    ; --- Setup RX Virtqueue (Queue 0) ---
    lea edx, [r13d + VIRTIO_REG_Q_SEL]
    xor ax, ax
    out dx, ax
    lea edx, [r13d + VIRTIO_REG_Q_SIZE]
    in  ax, dx
    movzx r14d, ax                      ; r14d = rx qsize
    test r14d, r14d
    jz .fail
    mov [net_rx_qsize], ax

    ; Compute avail & used ring pointers for RX
    lea rbx, [net_rx_ring]
    mov eax, r14d
    shl eax, 4                          ; avail_off = qsize * 16
    lea rbp, [rbx + rax]
    mov [net_rx_avail_ptr], rbp
    mov ecx, r14d
    shl ecx, 1
    add eax, ecx
    add eax, 6 + 4095
    and eax, ~4095                      ; used_off = align4096(avail_off + 6 + 2*qsize)
    lea rcx, [rbx + rax]
    mov [net_rx_used_ptr], rcx

    ; Populate NET_RX_BUFS descriptors and avail ring entries
    xor ecx, ecx
    lea r8, [net_rx_bufs]
.rx_fill:
    mov eax, ecx
    shl eax, 4                          ; desc offset = i * 16
    mov rdx, rcx
    shl rdx, 11                         ; buf offset = i * 2048
    add rdx, r8
    mov [rbx + rax + 0], rdx            ; desc.addr
    mov dword [rbx + rax + 8], NET_BUF_SIZE
    mov word [rbx + rax + 12], 2        ; VRING_DESC_F_WRITE
    mov word [rbx + rax + 14], 0        ; next
    mov [rbp + 4 + rcx*2], cx           ; avail.ring[i] = i
    inc ecx
    cmp ecx, NET_RX_BUFS
    jb .rx_fill
    mov word [rbp + 2], NET_RX_BUFS     ; avail.idx = 16
    mov word [net_rx_last_used], 0

    ; Give RX ring physical page frame (addr >> 12) to device
    mov eax, net_rx_ring
    shr eax, 12
    lea edx, [r13d + VIRTIO_REG_Q_ADDR]
    out dx, eax

    ; --- Setup TX Virtqueue (Queue 1) ---
    lea edx, [r13d + VIRTIO_REG_Q_SEL]
    mov ax, 1
    out dx, ax
    lea edx, [r13d + VIRTIO_REG_Q_SIZE]
    in  ax, dx
    movzx r14d, ax
    test r14d, r14d
    jz .fail
    mov [net_tx_qsize], ax

    lea rbx, [net_tx_ring]
    mov eax, r14d
    shl eax, 4
    lea rbp, [rbx + rax]
    mov [net_tx_avail_ptr], rbp
    mov ecx, r14d
    shl ecx, 1
    add eax, ecx
    add eax, 6 + 4095
    and eax, ~4095
    lea rcx, [rbx + rax]
    mov [net_tx_used_ptr], rcx

    mov eax, net_tx_ring
    shr eax, 12
    lea edx, [r13d + VIRTIO_REG_Q_ADDR]
    out dx, eax

    ; Set DRIVER_OK (0x07)
    lea edx, [r13d + VIRTIO_REG_STATUS]
    mov al, 0x07
    out dx, al

    ; Notify RX queue (0) that buffers are posted
    lea edx, [r13d + VIRTIO_REG_Q_NOTIFY]
    xor ax, ax
    out dx, ax

    mov byte [net_ready], 1
    mov eax, 1
    jmp .done

.fail:
    xor eax, eax
.done:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; net_send_frame(rsi=eth_frame, rcx=len)
; Prepends 10-byte zeroed virtio_net_hdr and transmits synchronously on TX q1
; ----------------------------------------------------------------------------
net_send_frame:
    push rbx
    push rbp
    push r12
    cmp byte [net_ready], 0
    je .ret
    cmp rcx, 1514
    jbe .len_ok
    mov rcx, 1514
.len_ok:
    ; Zero 10-byte virtio_net_hdr
    lea rdi, [net_tx_buf]
    mov qword [rdi], 0
    mov word  [rdi + 8], 0
    add rdi, 10
    mov r12, rcx
    call memcpy

    ; Setup TX descriptor 0
    lea rbx, [net_tx_ring]
    lea rax, [net_tx_buf]
    mov [rbx + 0], rax
    lea eax, [r12d + 10]
    mov [rbx + 8], eax
    mov word [rbx + 12], 0
    mov word [rbx + 14], 0

    ; Post descriptor 0 to TX avail ring
    mov rbp, [net_tx_avail_ptr]
    movzx eax, word [rbp + 2]           ; avail.idx
    movzx ecx, word [net_tx_qsize]
    xor edx, edx
    div ecx                             ; edx = avail.idx % qsize
    mov word [rbp + 4 + rdx*2], 0
    mfence
    inc word [rbp + 2]
    movzx r12d, word [rbp + 2]          ; expected used.idx
    mfence

    ; Notify TX queue (1)
    movzx edx, word [net_io_base]
    add dx, VIRTIO_REG_Q_NOTIFY
    mov ax, 1
    out dx, ax

    ; Wait for TX completion (bounded spin)
    mov rbx, [net_tx_used_ptr]
    mov ecx, 2000000
.wait_tx:
    movzx eax, word [rbx + 2]
    cmp eax, r12d
    je .ret
    pause
    dec ecx
    jnz .wait_tx
.ret:
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; net_poll() -> rax (1 if a packet was processed, 0 if queue empty)
; ----------------------------------------------------------------------------
net_poll:
    push rbx
    push rbp
    push r12
    push r13

    cmp byte [net_ready], 0
    je .empty

    mov rbx, [net_rx_used_ptr]
    movzx eax, word [rbx + 2]           ; used.idx
    movzx r12d, word [net_rx_last_used]
    cmp eax, r12d
    je .empty

    ; Read used_elem = used.ring[last_used % qsize]
    mov eax, r12d
    movzx ecx, word [net_rx_qsize]
    xor edx, edx
    div ecx                             ; edx = slot
    mov r13d, [rbx + 4 + rdx*8]         ; desc_id
    mov ecx,  [rbx + 4 + rdx*8 + 4]     ; pkt_len
    inc word [net_rx_last_used]

    ; Process Ethernet frame after 10-byte virtio_net_hdr
    cmp ecx, 24                         ; at least 10 + 14 eth header
    jb .repost
    mov rax, r13
    shl rax, 11                         ; desc_id * 2048
    lea rsi, [net_rx_bufs]
    add rsi, rax
    add rsi, 10
    sub ecx, 10
    call net_handle_frame

.repost:
    ; Return desc_id to RX avail ring
    mov rbp, [net_rx_avail_ptr]
    movzx eax, word [rbp + 2]
    movzx ecx, word [net_rx_qsize]
    xor edx, edx
    div ecx
    mov [rbp + 4 + rdx*2], r13w
    mfence
    inc word [rbp + 2]
    mfence
    movzx edx, word [net_io_base]
    add dx, VIRTIO_REG_Q_NOTIFY
    xor ax, ax
    out dx, ax

    mov eax, 1
    jmp .done
.empty:
    xor eax, eax
.done:
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; Internal: RFC 1071 16-bit Internet checksum
; net_checksum_add(eax=initial_sum, rsi=buf, rcx=len) -> eax (unfolded 32-bit sum)
; ----------------------------------------------------------------------------
net_checksum_add:
    push rsi
    push rcx
.loop2:
    cmp rcx, 2
    jb .odd
    movzx edx, word [rsi]
    add eax, edx
    add rsi, 2
    sub rcx, 2
    jmp .loop2
.odd:
    test rcx, rcx
    jz .done
    movzx edx, byte [rsi]
    add eax, edx
.done:
    pop rcx
    pop rsi
    ret

net_checksum_finish:
    ; Fold 32-bit sum in eax -> 16-bit ~sum in ax
    mov edx, eax
    shr edx, 16
    and eax, 0xFFFF
    add eax, edx
    mov edx, eax
    shr edx, 16
    add eax, edx
    not eax
    and eax, 0xFFFF
    ret

; ----------------------------------------------------------------------------
; Internal: Send ARP request for [net_dst_ip]
; ----------------------------------------------------------------------------
net_send_arp_req:
    push rbx
    lea rbx, [net_pkt_buf]
    ; Eth dst = FF:FF:FF:FF:FF:FF
    mov dword [rbx + 0], 0xFFFFFFFF
    mov word  [rbx + 4], 0xFFFF
    ; Eth src = net_mac
    lea rdi, [rbx + 6]
    lea rsi, [net_mac]
    mov rcx, 6
    call memcpy
    ; EtherType = 0x0806 (ARP)
    mov word [rbx + 12], 0x0608
    ; ARP header: HTYPE=1, PTYPE=0x0800, HLEN=6, PLEN=4, OPER=1 (request)
    mov word [rbx + 14], 0x0100
    mov word [rbx + 16], 0x0008
    mov byte [rbx + 18], 6
    mov byte [rbx + 19], 4
    mov word [rbx + 20], 0x0100
    ; SHA = net_mac, SPA = 10.0.2.15
    lea rdi, [rbx + 22]
    lea rsi, [net_mac]
    mov rcx, 6
    call memcpy
    mov dword [rbx + 28], NET_LOCAL_IP
    ; THA = 0, TPA = net_dst_ip
    mov dword [rbx + 32], 0
    mov word  [rbx + 36], 0
    mov eax, [net_dst_ip]
    mov [rbx + 38], eax

    mov rsi, rbx
    mov rcx, 42
    call net_send_frame
    pop rbx
    ret

; ----------------------------------------------------------------------------
; Internal: Send TCP packet
; edi = flags (byte), rsi = payload (or 0), rcx = payload_len
; ----------------------------------------------------------------------------
net_send_tcp:
    push rbx
    push rbp
    push r12
    push r13
    push r14

    mov r12d, edi                       ; flags
    mov r13, rsi                        ; payload ptr
    mov r14, rcx                        ; payload len

    lea rbx, [net_pkt_buf]

    ; --- Ethernet header (14 bytes) ---
    lea rdi, [rbx + 0]
    lea rsi, [net_gw_mac]
    mov rcx, 6
    call memcpy
    lea rdi, [rbx + 6]
    lea rsi, [net_mac]
    mov rcx, 6
    call memcpy
    mov word [rbx + 12], 0x0008         ; EtherType 0x0800 (IPv4)

    ; --- IPv4 header (20 bytes at rbx+14) ---
    mov byte [rbx + 14], 0x45           ; ver=4, ihl=5
    mov byte [rbx + 15], 0x00           ; DSCP/ECN
    lea eax, [r14d + 40]                ; total_len = 20 + 20 + payload_len
    xchg al, ah
    mov [rbx + 16], ax
    mov ax, [net_ip_id]
    inc word [net_ip_id]
    xchg al, ah
    mov [rbx + 18], ax
    mov word [rbx + 20], 0x0040         ; DF flag
    mov byte [rbx + 22], 64             ; TTL
    mov byte [rbx + 23], 6              ; proto = TCP
    mov word [rbx + 24], 0              ; checksum placeholder
    mov dword [rbx + 26], NET_LOCAL_IP
    mov eax, [net_dst_ip]
    mov [rbx + 30], eax

    ; Compute IPv4 header checksum
    xor eax, eax
    lea rsi, [rbx + 14]
    mov rcx, 20
    call net_checksum_add
    call net_checksum_finish
    mov [rbx + 24], ax

    ; --- TCP header (20 bytes at rbx+34) ---
    mov word [rbx + 34], NET_LOCAL_PORT_BE
    mov ax, [net_dst_port_be]
    mov [rbx + 36], ax
    mov eax, [net_tcp_seq]
    bswap eax
    mov [rbx + 38], eax
    mov eax, [net_tcp_ack]
    bswap eax
    mov [rbx + 42], eax
    mov byte [rbx + 46], 0x50           ; data offset = 5 (20 bytes)
    mov [rbx + 47], r12b                ; flags
    mov word [rbx + 48], 0x0040         ; window = 16384 (0x4000 BE -> 0x0040)
    mov word [rbx + 50], 0              ; checksum placeholder
    mov word [rbx + 52], 0              ; urgent ptr

    ; Copy payload if any
    test r14, r14
    jz .no_payload
    lea rdi, [rbx + 54]
    mov rsi, r13
    mov rcx, r14
    call memcpy
.no_payload:

    ; Compute TCP checksum (pseudo-header + TCP header + payload)
    ; Pseudo-header: src_ip (4), dst_ip (4), 0x00, 0x06, tcp_len_be (2)
    sub rsp, 16
    mov dword [rsp + 0], NET_LOCAL_IP
    mov eax, [net_dst_ip]
    mov [rsp + 4], eax
    mov byte [rsp + 8], 0
    mov byte [rsp + 9], 6
    lea eax, [r14d + 20]
    xchg al, ah
    mov [rsp + 10], ax

    xor eax, eax
    mov rsi, rsp
    mov rcx, 12
    call net_checksum_add
    lea rsi, [rbx + 34]
    lea rcx, [r14 + 20]
    call net_checksum_add
    call net_checksum_finish
    mov [rbx + 50], ax
    add rsp, 16

    ; Send full Ethernet frame (54 + payload_len bytes)
    mov rsi, rbx
    lea rcx, [r14 + 54]
    call net_send_frame

    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; Internal: Handle incoming Ethernet frame (rsi=frame, rcx=len)
; ----------------------------------------------------------------------------
net_handle_frame:
    push rbx
    push rbp
    push r12
    push r13

    mov rbx, rsi
    mov r12, rcx
    movzx eax, word [rbx + 12]          ; EtherType (raw LE)
    cmp ax, 0x0608                      ; 0x0806 ARP
    je .handle_arp
    cmp ax, 0x0008                      ; 0x0800 IPv4
    je .handle_ipv4
    jmp .done

.handle_arp:
    cmp r12, 42
    jb .done
    movzx eax, word [rbx + 20]          ; ARP OPER
    cmp ax, 0x0200                      ; 0x0002 = Reply
    jne .arp_check_req
    mov eax, [rbx + 28]                 ; SPA
    cmp eax, [net_dst_ip]
    jne .done
    lea rdi, [net_gw_mac]
    lea rsi, [rbx + 22]                 ; SHA
    mov rcx, 6
    call memcpy
    mov byte [net_arp_resolved], 1
    jmp .done

.arp_check_req:
    cmp ax, 0x0100                      ; 0x0001 = Request
    jne .done
    cmp dword [rbx + 38], NET_LOCAL_IP  ; TPA == 10.0.2.15?
    jne .done
    ; Send ARP Reply
    lea rbp, [net_pkt_buf]
    lea rdi, [rbp + 0]
    lea rsi, [rbx + 6]                  ; Eth dst = requester MAC
    mov rcx, 6
    call memcpy
    lea rdi, [rbp + 6]
    lea rsi, [net_mac]
    mov rcx, 6
    call memcpy
    mov word [rbp + 12], 0x0608
    mov word [rbp + 14], 0x0100
    mov word [rbp + 16], 0x0008
    mov byte [rbp + 18], 6
    mov byte [rbp + 19], 4
    mov word [rbp + 20], 0x0200         ; Reply
    lea rdi, [rbp + 22]
    lea rsi, [net_mac]
    mov rcx, 6
    call memcpy
    mov dword [rbp + 28], NET_LOCAL_IP
    lea rdi, [rbp + 32]
    lea rsi, [rbx + 22]
    mov rcx, 6
    call memcpy
    mov eax, [rbx + 28]
    mov [rbp + 38], eax
    mov rsi, rbp
    mov rcx, 42
    call net_send_frame
    jmp .done

.handle_ipv4:
    cmp r12, 34
    jb .done
    cmp byte [rbx + 23], 6              ; proto == TCP
    jne .done
    cmp dword [rbx + 30], NET_LOCAL_IP  ; dst_ip == 10.0.2.15
    jne .done

    ; Compute IP header length (ihl * 4) and total IP length
    movzx eax, byte [rbx + 14]
    and eax, 0x0F
    shl eax, 2                          ; ihl_bytes
    movzx ecx, word [rbx + 16]
    xchg cl, ch                         ; ip_total_len
    cmp ecx, eax
    jb .done

    lea rbp, [rbx + 14]
    add rbp, rax                        ; rbp = TCP header
    sub ecx, eax                        ; ecx = tcp_seg_len
    cmp ecx, 20
    jb .done

    ; Check ports
    mov ax, [rbp + 0]                   ; src_port
    cmp ax, [net_dst_port_be]
    jne .done
    cmp word [rbp + 2], NET_LOCAL_PORT_BE
    jne .done

    movzx edx, byte [rbp + 13]          ; TCP flags
    test dl, 0x04                       ; RST?
    jz .not_rst
    mov byte [net_tcp_state], 0xFF
    jmp .done
.not_rst:
    ; Check SYN-ACK when in SYN_SENT (state 1)
    cmp byte [net_tcp_state], 1
    jne .check_data
    mov al, dl
    and al, 0x12                        ; SYN | ACK
    cmp al, 0x12
    jne .done
    mov eax, [rbp + 4]                  ; peer seq
    bswap eax
    inc eax
    mov [net_tcp_ack], eax
    mov byte [net_tcp_state], 2         ; ESTABLISHED
    mov edi, 0x10                       ; ACK
    xor esi, esi
    xor ecx, ecx
    call net_send_tcp
    jmp .done

.check_data:
    cmp byte [net_tcp_state], 2
    jne .done
    movzx eax, byte [rbp + 12]
    shr eax, 4
    shl eax, 2                          ; tcp_hdr_len
    cmp ecx, eax
    jbe .done
    sub ecx, eax                        ; payload_len
    lea r13, [rbp + rax]                ; payload ptr

    ; Advance ack and ACK the payload
    add [net_tcp_ack], ecx
    push rcx
    mov edi, 0x10
    xor esi, esi
    xor ecx, ecx
    call net_send_tcp
    pop rcx

    ; Scan payload for "101 " (HTTP 101 Switching Protocols)
    cmp rcx, 4
    jb .done
    sub rcx, 3
.scan_101:
    cmp dword [r13], 0x20313031         ; "101 " in LE
    je .ws_ok
    inc r13
    dec rcx
    jnz .scan_101
    jmp .done
.ws_ok:
    mov byte [net_tcp_state], 3         ; WS_UPGRADED

.done:
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; ----------------------------------------------------------------------------
; net_connect_relay(edi=ipv4_be, si=port_host) -> rax (1=connected, 0=timeout)
; ----------------------------------------------------------------------------
net_connect_relay:
    push rbx
    push r12

    cmp byte [net_ready], 0
    je .fail

    mov [net_dst_ip], edi
    mov [net_dst_port], si
    mov ax, si
    xchg al, ah
    mov [net_dst_port_be], ax

    mov byte [net_arp_resolved], 0
    mov byte [net_tcp_state], 0
    mov byte [net_ws_connected], 0
    mov dword [net_tcp_seq], 0x12345678
    mov dword [net_tcp_ack], 0

    ; 1. ARP resolve gateway/host IP (up to 3 attempts)
    mov r12d, 3
.arp_try:
    call net_send_arp_req
    mov ebx, 3000000
.arp_wait:
    call net_poll
    cmp byte [net_arp_resolved], 1
    je .arp_ok
    pause
    dec ebx
    jnz .arp_wait
    dec r12d
    jnz .arp_try
    jmp .fail

.arp_ok:
    ; 2. TCP SYN -> wait SYN-ACK -> ACK
    mov byte [net_tcp_state], 1
    mov edi, 0x02                       ; SYN
    xor esi, esi
    xor ecx, ecx
    call net_send_tcp
    inc dword [net_tcp_seq]

    mov ebx, 8000000
.syn_wait:
    call net_poll
    cmp byte [net_tcp_state], 2
    je .tcp_ok
    cmp byte [net_tcp_state], 0xFF      ; RST (connection refused)
    je .fail
    pause
    dec ebx
    jnz .syn_wait
    jmp .fail

.tcp_ok:
    ; 3. Send HTTP/1.1 WebSocket Upgrade request
    mov edi, 0x18                       ; PSH | ACK
    lea rsi, [net_ws_upgrade_req]
    mov ecx, net_ws_upgrade_len
    call net_send_tcp
    add dword [net_tcp_seq], net_ws_upgrade_len

    mov ebx, 8000000
.ws_wait:
    call net_poll
    cmp byte [net_tcp_state], 3
    je .ws_connected
    cmp byte [net_tcp_state], 0xFF
    je .fail
    pause
    dec ebx
    jnz .ws_wait
    jmp .fail

.ws_connected:
    mov byte [net_ws_connected], 1
    mov eax, 1
    jmp .done

.fail:
    xor eax, eax
.done:
    pop r12
    pop rbx
    ret

; ============================================================================
section .rodata
net_ws_upgrade_req:
    db "GET /ws HTTP/1.1", 13, 10
    db "Host: 10.0.2.2:8080", 13, 10
    db "Upgrade: websocket", 13, 10
    db "Connection: Upgrade", 13, 10
    db "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", 13, 10
    db "Sec-WebSocket-Version: 13", 13, 10
    db 13, 10
net_ws_upgrade_len equ $ - net_ws_upgrade_req

; ============================================================================
section .bss
alignb 4096
net_rx_ring:        resb 16384
alignb 4096
net_tx_ring:        resb 16384
alignb 4096
net_rx_bufs:        resb NET_RX_BUFS * NET_BUF_SIZE
alignb 16
net_tx_buf:         resb NET_BUF_SIZE
net_pkt_buf:        resb 1600

net_rx_avail_ptr:   resq 1
net_rx_used_ptr:    resq 1
net_tx_avail_ptr:   resq 1
net_tx_used_ptr:    resq 1

net_dst_ip:         resd 1
net_tcp_seq:        resd 1
net_tcp_ack:        resd 1

net_io_base:        resw 1
net_rx_qsize:       resw 1
net_tx_qsize:       resw 1
net_rx_last_used:   resw 1
net_dst_port:       resw 1
net_dst_port_be:    resw 1
net_ip_id:          resw 1

net_mac:            resb 6
net_gw_mac:         resb 6
net_ready:          resb 1
net_arp_resolved:   resb 1
net_tcp_state:      resb 1
net_ws_connected:   resb 1
