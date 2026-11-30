#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <sys/mman.h>
typedef unsigned char u8;
extern u8 spd_selector(u8, u8);
extern const u8 *next_guid_hob(const u8 *);
extern unsigned original_selector(unsigned, unsigned);
extern const u8 *original_hob(const u8 *);
int main(void) {
    for (unsigned a=0; a<256; ++a)
        for (unsigned b=0; b<256; ++b)
            if ((u8)original_selector(a,b)!=spd_selector((u8)a,(u8)b)) return 1;
    /* All sequences of 0..7 generic HOBs before an end or GUID HOB;
       varying 8-byte-multiple lengths and arbitrary header alignment. */
    u8 *buf=mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_32BIT,-1,0);
    if(buf==MAP_FAILED || (uintptr_t)buf>UINT32_MAX-4096u) return 3;
    for (unsigned align=0; align<8; ++align)
      for (unsigned n=0; n<8; ++n)
        for (unsigned mask=0; mask<(1u<<n); ++mask)
          for (unsigned guid=0; guid<2; ++guid) {
            unsigned p=align;
            for (unsigned i=0; i<256; ++i) buf[i]=0;
            for (unsigned i=0; i<n; ++i) {
              buf[p]= (u8)(2+i%2); buf[p+2]=(u8)((mask>>i)&1 ? 24 : 16); p+=buf[p+2];
            }
            if (guid) {buf[p]=4; buf[p+2]=24; buf[p+24]=255; buf[p+25]=255; buf[p+26]=8;}
            else {buf[p]=255; buf[p+1]=255; buf[p+2]=8;}
            const u8 *expected=guid ? buf+p : (const u8*)0;
            if (original_hob(buf+align)!=expected || next_guid_hob(buf+align)!=expected) return 2;
          }
    if(munmap(buf,4096)) return 4;
    puts("PASS selector=65536 hob=4080"); return 0;
}
