# Makefile — C Soyut Makinesi, UB Optimizasyon Tuzakları & İkili Güvenlik Denetimi Labı
# Yazar: expo

CC = gcc
CFLAGS = -std=c11 -Wall -Wextra
PYTHON = python3

BINARIES = \
	tasima_O0 tasima_O2 tasima_wrapv \
	null_O0 null_O2 null_korumali \
	dse_O0 dse_O2 \
	alias_O0 alias_O2 alias_no_strict

.PHONY: all run ubsan asm-diff audit clean

all: $(BINARIES)

# 1. Signed Integer Overflow (UB)
tasima_O0: tasima_kontrolu.c
	$(CC) $(CFLAGS) -O0 -o $@ $<

tasima_O2: tasima_kontrolu.c
	$(CC) $(CFLAGS) -O2 -o $@ $<

tasima_wrapv: tasima_kontrolu.c
	$(CC) $(CFLAGS) -O2 -fwrapv -o $@ $<

# 2. Dereference sonrası NULL kontrolünün silinmesi
null_O0: null_silme.c
	$(CC) $(CFLAGS) -O0 -o $@ $<

null_O2: null_silme.c
	$(CC) $(CFLAGS) -O2 -o $@ $<

null_korumali: null_silme.c
	$(CC) $(CFLAGS) -O2 -fno-delete-null-pointer-checks -o $@ $<

# 3. Dead Store Elimination (DSE) ile silinen memset
dse_O0: anahtar_silme_dse.c
	$(CC) $(CFLAGS) -O0 -o $@ $<

dse_O2: anahtar_silme_dse.c
	$(CC) $(CFLAGS) -O2 -o $@ $<

# 4. Strict Aliasing / Type Punning
alias_O0: strict_aliasing_lab.c
	$(CC) $(CFLAGS) -O0 -o $@ $<

alias_O2: strict_aliasing_lab.c
	$(CC) $(CFLAGS) -O2 -o $@ $<

alias_no_strict: strict_aliasing_lab.c
	$(CC) $(CFLAGS) -O2 -fno-strict-aliasing -o $@ $<

run: all
	@echo "=== [1] TASIMA KONTROLU (-O0 vs -O2 vs -O2 -fwrapv) ==="
	./tasima_O0
	./tasima_O2
	./tasima_wrapv
	@echo "=== [2] NULL KONTROLU (-O0 vs -O2 vs -fno-delete-null-pointer-checks) ==="
	./null_O0
	./null_O2
	./null_korumali
	@echo "=== [3] DSE MEMSET (-O0 vs -O2) ==="
	./dse_O0
	./dse_O2
	@echo "=== [4] STRICT ALIASING (-O0 vs -O2 vs -fno-strict-aliasing) ==="
	./alias_O0
	./alias_O2
	./alias_no_strict

ubsan: tasima_kontrolu.c
	$(CC) $(CFLAGS) -O1 -g -fsanitize=undefined -o tasima_ubsan tasima_kontrolu.c
	./tasima_ubsan

asm-diff: all
	@echo "=== objdump: boyut_tasima_kontrol_zafiyetli (-O2) ==="
	objdump -d -M intel tasima_O2 | awk '/<boyut_tasima_kontrol_zafiyetli>:/,/^$$/'
	@echo "=== objdump: paket_birlestir_zafiyetli (-O2 vs -O2 -fwrapv) ==="
	objdump -d -M intel tasima_O2 | awk '/<paket_birlestir_zafiyetli>:/,/^$$/'
	objdump -d -M intel tasima_wrapv | awk '/<paket_birlestir_zafiyetli>:/,/^$$/'
	@echo "=== objdump: yetki_oku_zafiyetli (-O2 vs -fno-delete-null-pointer-checks) ==="
	objdump -d -M intel null_O2 | awk '/<yetki_oku_zafiyetli>:/,/^$$/'
	objdump -d -M intel null_korumali | awk '/<yetki_oku_zafiyetli>:/,/^$$/'

# Not: Denetci bulgu tespit ettiginde bilerek exit code 2 dondurur (CI/CD uyumlu, maskeleme yok).
audit: all
	$(PYTHON) ub_silinen_kontrol_denetci.py --diff tasima_O0 tasima_O2
	$(PYTHON) ub_silinen_kontrol_denetci.py --diff null_O0 null_O2
	$(PYTHON) ub_silinen_kontrol_denetci.py --diff dse_O0 dse_O2

clean:
	rm -f $(BINARIES) tasima_ubsan
