NASM := nasm
LD   := ld
QEMU := qemu-system-x86_64

TARGET := challenger-zero-os.elf
OBJ    := build/kernel.o
SRCS   := $(wildcard src/*.asm)

.PHONY: all clean run run-net size

all: $(TARGET) size

build:
	@mkdir -p build

$(OBJ): $(SRCS) | build
	$(NASM) -f elf32 -I src/ src/kernel.asm -o $(OBJ)

$(TARGET): $(OBJ) linker.ld
	$(LD) -m elf_i386 -T linker.ld -nostdlib -s -o $(TARGET) $(OBJ)

size: $(TARGET)
	@ls -la $(TARGET) | awk '{printf "Kernel binary: %s bytes (pure x86-64 NASM, 0 gcc, 0 libc, 0 Linux)\n", $$5}'

run: $(TARGET)
	$(QEMU) -kernel $(TARGET) -m 64M -nographic -no-reboot -no-shutdown

run-net: $(TARGET)
	$(QEMU) -kernel $(TARGET) -m 64M -nographic -no-reboot -no-shutdown \
		-netdev user,id=net0 \
		-device virtio-net-pci,netdev=net0,disable-modern=on

clean:
	rm -rf build $(TARGET)
