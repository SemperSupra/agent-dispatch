/* Independent finite fixture oracle for the diagnostic guard contract. */
#include <assert.h>
#include <stdio.h>
#include "policy.inc"

struct permitted { uint64_t va, pa; size_t size; bool write; };
static const struct permitted allowed[] = {
    {0x5000,0x80008000,256,false},
    {0x6008,0x80009008,8,false},
    {0x6010,0x80009010,8,false},
    {0x6018,0x80009018,8,false},
    {0x6028,0x80009028,8,false},
    {0x6030,0x80009030,8,false},
    {0x6038,0x80009038,8,false},
    {0x7000,0x8000a000,4,false},
    {0x7000,0x8000a000,4,true},
    {0x7004,0x8000a004,4,false},
    {0x7008,0x8000a008,8,false},
    {0x7008,0x8000a008,4,true},
};
static bool oracle(uint64_t pdb,uint64_t va,uint64_t pa,size_t n,bool write)
{
    if (pdb != 0x80003000) return false;
    for (size_t i=0;i<sizeof(allowed)/sizeof(allowed[0]);++i)
        if (allowed[i].va==va && allowed[i].pa==pa &&
            allowed[i].size==n && allowed[i].write==write) return true;
    return false;
}
int main(void)
{
    unsigned modes=0,mode_pass=0,shapes=0,shape_pass=0,ptes=0,pte_pass=0,pdes=0;
    for (unsigned mask=0;mask<32;++mask) {
        bool expected=mask==7;
        bool got=cre_r80_mode(mask&1,mask&2,mask&4,mask&8,(mask&16)?0x80001000:0);
        assert(got==expected); ++modes; mode_pass+=got;
    }
    const uint64_t dbs[]={0x80003000,0x80004000,0x57000000};
    const size_t sizes[]={0,4,8,12,256,257,SIZE_MAX};
    const uint64_t vas[]={0x5000,0x6008,0x6010,0x6018,0x6028,0x6030,0x6038,
                          0x7000,0x7004,0x7008,0x5004,0x6fff,0x8000,UINT64_MAX};
    for (size_t v=0;v<sizeof(vas)/sizeof(*vas);++v) {
        uint64_t candidate=0x80003000+vas[v];
        uint64_t pas[]={candidate,candidate+4,0x57000000};
        for(size_t p=0;p<3;++p) for(size_t d=0;d<3;++d)
          for(size_t n=0;n<sizeof(sizes)/sizeof(*sizes);++n) for(unsigned w=0;w<2;++w) {
            bool got=cre_r80_shape(dbs[d],vas[v],pas[p],sizes[n],w);
            assert(got==oracle(dbs[d],vas[v],pas[p],sizes[n],w));
            ++shapes; shape_pass+=got;
        }
    }
    const uint32_t pde_values[]={0,1,0x800045,0x800041,0x570005,0xffffffff};
    for(size_t a=0;a<6;++a) for(size_t b=0;b<6;++b) {
        assert(cre_r80_pde(pde_values[a],pde_values[b])==(a==0&&b==2));
        ++pdes;
    }
    /* Independently enumerate the original low valid/readonly and high
       read-disable bit contract. No claim about other GM20B PTE forms. */
    for(unsigned page=5;page<=8;++page) for(unsigned alias=0;alias<3;++alias)
      for(unsigned flags=0;flags<8;++flags) for(unsigned h=0;h<3;++h)
        for(unsigned w=0;w<2;++w) {
        uint64_t va=((uint64_t)page<<12)+8;
        uint64_t pa=0x80003000+va+(alias==1?4:alias==2?4096:0);
        uint32_t frame=(uint32_t)((0x80003000+((uint64_t)page<<12))>>8);
        uint32_t high=h==0?0:h==1?0x40000000:1;
        bool expected=page<=7 && alias==0 && (flags==1||flags==5) &&
                      h<=1 && (w?flags==1:h==0);
        bool got=cre_r80_pte(va,pa,frame|flags,high,w);
        assert(got==expected); ++ptes; pte_pass+=got;
    }
    assert(mode_pass==1&&shape_pass==12&&pte_pass==12);
    printf("{\"classification\":\"PASS\",\"mode_cases\":%u,\"mode_admitted\":%u,"
           "\"shape_cases\":%u,\"shape_admitted\":%u,\"pde_cases\":%u,"
           "\"pte_cases\":%u,\"pte_admitted\":%u,\"native_execution\":false}\n",
           modes,mode_pass,shapes,shape_pass,pdes,ptes,pte_pass);
    return 0;
}
