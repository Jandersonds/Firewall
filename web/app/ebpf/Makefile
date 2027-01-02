CLANG ?= clang
SRC   := fw_xdp.c
OBJ   := fw_xdp.o
ARCH  := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/;s/armv7l/arm/')
MULTIARCH := $(shell gcc -print-multiarch 2>/dev/null || echo x86_64-linux-gnu)

CFLAGS := -O2 -g -target bpf -Wall -Wextra -Werror \
          -D__TARGET_ARCH_$(ARCH) \
          -I/usr/include/$(MULTIARCH)

.PHONY: all clean

all: $(OBJ)

$(OBJ): $(SRC)
	$(CLANG) $(CFLAGS) -c $(SRC) -o $(OBJ)

clean:
	rm -f $(OBJ)
