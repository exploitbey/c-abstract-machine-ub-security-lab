/*
 * strict_aliasing_lab.c — Strict Aliasing Kuralı ve Tip Dönüştürme (Type Punning) Tuzağı
 * Yazar: expo
 *
 * C standardının Strict Aliasing kuralına göre uyumsuz tiplerdeki iki işaretçi
 * (örneğin uint32_t* ve uint16_t*) aynı bellek adresini gösteremez.
 * GCC -O2 altında bunu kesin gerçek sayarak belleği tekrar okumaz ve eski yazmaç değerini döner!
 * Linux çekirdeği bu yüzden daima '-fno-strict-aliasing' bayrağıyla derlenir.
 *
 * Derleme karşılaştırması:
 *   gcc -O0 -std=c11 -Wall -Wextra -o alias_O0 strict_aliasing_lab.c
 *   gcc -O2 -std=c11 -Wall -Wextra -o alias_O2 strict_aliasing_lab.c
 *   gcc -O2 -fno-strict-aliasing -std=c11 -Wall -Wextra -o alias_no_strict strict_aliasing_lab.c
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/*
 * ZAFİYETLİ TYPE PUNNING:
 * a (uint32_t*) ve b (uint16_t*) aynı adresi gösteriyor olsa bile derleyici -O2'de
 * bunların çakışamayacağını varsayar; *b = 0xBEEF yazımından sonra *a'yı yeniden okumaz!
 */
__attribute__((noinline))
uint32_t bayrak_guncelle_zafiyetli(uint32_t *a, uint16_t *b) {
    *a = 0x11223344U;
    *b = 0xBEEFU;
    return *a; /* -O2'de derleyici doğrudan sabit 0x11223344 döndürür! */
}

/*
 * GÜVENLİ TYPE PUNNING (memcpy):
 * Standart C'de tipler arası ham bayt aktarımı memcpy() ile yapıldığında Strict Aliasing
 * ihlal edilmez ve modern derleyiciler bunu tek bir yazmaç komutuna optimize eder.
 */
__attribute__((noinline))
uint32_t bayrak_guncelle_guvenli(uint32_t baslangic, uint16_t alt_parca) {
    uint32_t deger = baslangic;
    memcpy(&deger, &alt_parca, sizeof(alt_parca));
    return deger;
}

int main(void) {
    uint32_t alan = 0;
    void *ham_adres = &alan;

    /* Derleyicinin uyarmasını önlemek için void* üzerinden aynı adresi iki tiple geçiriyoruz (UB!) */
    uint32_t *p32 = (uint32_t *)ham_adres;
    uint16_t *p16 = (uint16_t *)ham_adres;

    uint32_t sonuc_zaf = bayrak_guncelle_zafiyetli(p32, p16);
    uint32_t gercek_ram = *(volatile uint32_t *)&alan;
    uint32_t sonuc_guv = bayrak_guncelle_guvenli(0x11223344U, 0xBEEFU);

    printf("[*] Zafiyetli Strict Aliasing donusu : 0x%08X (Gercek RAM: 0x%08X)\n",
           sonuc_zaf, gercek_ram);
    printf("[*] Guvenli memcpy() donusu          : 0x%08X\n", sonuc_guv);

    if (sonuc_zaf != gercek_ram) {
        printf("[!] UYARI: Derleyici -O2 optimizasyonu bellek yazimini gormezden geldi!\n");
    } else {
        printf("[+] Bu derleme modunda degerler tutarli (-O0 veya -fno-strict-aliasing).\n");
    }
    return 0;
}
