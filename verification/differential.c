#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include "verified_bytes.h"
void *zero_buffer(void *, size_t);
void *move_buffer(void *, const void *, size_t);
int64_t compare_buffer(const void *, const void *, size_t);
typedef void *(__attribute__((ms_abi)) *zero_fn)(void *,size_t);
typedef void *(__attribute__((ms_abi)) *move_fn)(void *,const void *,size_t);
typedef int64_t (__attribute__((ms_abi)) *compare_fn)(const void *,const void *,size_t);
static void *load_code(const unsigned char *p, size_t n) {
    void *m = mmap(NULL,4096,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(m!=MAP_FAILED); memcpy(m,p,n); assert(!mprotect(m,4096,PROT_READ|PROT_EXEC)); return m;
}
int main(void) {
    void *z=load_code(code0,sizeof code0), *m=load_code(code1,sizeof code1), *c=load_code(code2,sizeof code2);
    zero_fn original_zero=(zero_fn)z; move_fn original_move=(move_fn)m; compare_fn original_compare=(compare_fn)c;
    uint8_t a[512],b[512],q[512]; size_t nz=0,nm=0,nc=0;
    for(size_t n=0;n<=256;n++) for(size_t x=0;x<16;x++) {
        for(size_t i=0;i<sizeof a;i++) a[i]=b[i]=(uint8_t)(i*37+n+x);
        assert(original_zero(a+32+x,n)==a+32+x); assert(zero_buffer(b+32+x,n)==b+32+x);
        assert(!memcmp(a,b,sizeof a)); ++nz;
    }
    for(size_t n=0;n<=256;n++) for(size_t x=0;x<32;x++) for(size_t y=0;y<32;y++) {
        for(size_t i=0;i<sizeof a;i++) a[i]=b[i]=(uint8_t)(i*37+n+x+y);
        assert(original_move(a+32+x,a+32+y,n)==a+32+x); assert(move_buffer(b+32+x,b+32+y,n)==b+32+x);
        assert(!memcmp(a,b,sizeof a)); ++nm;
    }
    for(size_t n=0;n<=256;n++) for(size_t j=0;j<=n;j++) for(size_t x=0;x<4;x++) {
        for(size_t i=0;i<sizeof a;i++) a[i]=q[i]=(uint8_t)(i*37+n+x);
        if(j<n) q[32+j]^=(uint8_t)(1u<<(x+1));
        if(n==0) q[31]^=(uint8_t)(1u<<x);
        assert(original_compare(a+32,q+32,n)==compare_buffer(a+32,q+32,n)); ++nc;
    }
    assert(!munmap(z,4096)); assert(!munmap(m,4096)); assert(!munmap(c,4096));
    printf("PASS zero=%zu move=%zu compare=%zu\n",nz,nm,nc);
}
