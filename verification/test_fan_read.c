#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint64_t (*reader)(void *, uint16_t, uint16_t *);
uint64_t fan_read_model(void *, reader, uint16_t, uint16_t, uint32_t, uint8_t, uint16_t *);
struct mock {
    unsigned char pad[24];
    reader read;
    uint8_t values[2];
    uint64_t status[2];
    uint16_t trace[2];
    unsigned calls;
};
struct fixture {
    unsigned char pad[0x44];
    uint16_t first, second;
    uint32_t mode;
    unsigned char pad2[4];
    struct mock *mock;
};
_Static_assert(offsetof(struct mock, read)==0x18, "mock ABI");
_Static_assert(offsetof(struct fixture, mock)==0x50, "fixture ABI");
_Static_assert(offsetof(struct fixture, first)==0x44, "fixture ABI");
_Static_assert(offsetof(struct fixture, mode)==0x48, "fixture ABI");
extern uint64_t original_fan_read(struct fixture *, uint32_t, uint16_t *);
static uint64_t mock_read(void *p, uint16_t addr, uint16_t *out)
{
    struct mock *m=p;
    if (m->calls>=2) abort();
    unsigned n=m->calls++;
    m->trace[n]=addr;
    if (!(m->status[n]>>63)) *out=m->values[n];
    return m->status[n];
}
static void compare(unsigned mode, unsigned selector, unsigned lo, unsigned hi,
                    uint64_t s0, uint64_t s1, unsigned nullcase)
{
    struct mock a={.read=mock_read,.values={lo,hi},.status={s0,s1}}, b=a;
    struct fixture f={.first=0x1234,.second=0x5678,.mode=mode,.mock=&a};
    uint16_t x[3]={0xa5a5,0x7777,0x5a5a}, y[3]={0xa5a5,0x7777,0x5a5a};
    if(nullcase==2) f.mock=NULL;
    uint64_t u=original_fan_read(nullcase==1?NULL:&f,selector,nullcase==3?NULL:x+1);
    uint64_t v=fan_read_model(nullcase==1||nullcase==2?NULL:&b,mock_read,f.first,f.second,mode,selector,nullcase==3?NULL:y+1);
    if(u!=v || memcmp(x,y,sizeof x) || a.calls!=b.calls || memcmp(a.trace,b.trace,sizeof a.trace)) {
        fprintf(stderr,"mismatch mode=%u selector=%u lo=%u hi=%u null=%u\n",mode,selector,lo,hi,nullcase);abort();
    }
}
int main(void)
{
    unsigned long cases=0;
    for(unsigned mode=0;mode<2;mode++)
      for(unsigned selector=0;selector<2;selector++)
        for(unsigned lo=0;lo<256;lo++)
          for(unsigned hi=0;hi<256;hi++) {
            compare(mode,selector,lo,hi,0,0,0);cases++;
          }
    for(unsigned mode=2;mode<4;mode++)
      for(unsigned selector=0;selector<2;selector++)
        for(unsigned lo=0;lo<256;lo++) {
            compare(mode,selector,lo,0,0,0,0);cases++;
        }
    const uint64_t statuses[]={0,3,0x1234,UINT64_C(0x8000000000000007)};
    const unsigned data[]={0,1,9,0x99,0xa0,0xff};
    for(unsigned mode=0;mode<4;mode++)
      for(unsigned selector=0;selector<2;selector++)
        for(unsigned i=0;i<6;i++) for(unsigned j=0;j<6;j++)
          for(unsigned s=0;s<4;s++) for(unsigned t=0;t<4;t++) {
            compare(mode,selector,data[i],data[j],statuses[s],statuses[t],0);cases++;
          }
    for(unsigned n=1;n<4;n++) {compare(0,0,0,0,0,0,n);cases++;}
    printf("PASS cases=%lu\n",cases);return 0;
}
