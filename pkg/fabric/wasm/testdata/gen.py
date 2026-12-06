# generates ops.c and table.js for differential testing of the interpreter
import json
I32=[('add','a+b'),('sub','a-b'),('mul','a*b'),('div_s','a/b'),('div_u','(int)((unsigned)a/(unsigned)b)'),('rem_s','a%b'),('rem_u','(int)((unsigned)a%(unsigned)b)'),
 ('and','a&b'),('or','a|b'),('xor','a^b'),('shl','a<<(b&31)'),('shr_s','a>>(b&31)'),('shr_u','(int)((unsigned)a>>(b&31))'),
 ('rotl','(int)__builtin_rotateleft32((unsigned)a,(unsigned)b)'),('rotr','(int)__builtin_rotateright32((unsigned)a,(unsigned)b)'),
 ('eq','a==b'),('ne','a!=b'),('lt_s','a<b'),('lt_u','(unsigned)a<(unsigned)b'),('gt_s','a>b'),('gt_u','(unsigned)a>(unsigned)b'),
 ('le_s','a<=b'),('le_u','(unsigned)a<=(unsigned)b'),('ge_s','a>=b'),('ge_u','(unsigned)a>=(unsigned)b')]
I32U=[('clz','a?__builtin_clz(a):32'),('ctz','a?__builtin_ctz(a):32'),('popcnt','__builtin_popcount(a)'),('eqz','a==0'),('ext8','(signed char)a'),('ext16','(short)a')]
I64=[(n,e.replace('(int)','(long long)').replace('unsigned','unsigned long long').replace('&31','&63').replace('rotateleft32','rotateleft64').replace('rotateright32','rotateright64')) for n,e in I32]
I64U=[('clz','a?__builtin_clzll(a):64'),('ctz','a?__builtin_ctzll(a):64'),('popcnt','__builtin_popcountll(a)'),('eqz','a==0'),('ext8','(signed char)a'),('ext16','(short)a'),('ext32','(int)a')]
FB=[('add','a+b'),('sub','a-b'),('mul','a*b'),('div','a/b'),('min','__builtin_wasm_min_f%d(a,b)'),('max','__builtin_wasm_max_f%d(a,b)'),('copysign','__builtin_copysign%s(a,b)')]
FC=[('eq','a==b'),('ne','a!=b'),('lt','a<b'),('gt','a>b'),('le','a<=b'),('ge','a>=b')]
FU=[('abs','__builtin_fabs%s(a)'),('neg','-a'),('ceil','__builtin_ceil%s(a)'),('floor','__builtin_floor%s(a)'),('trunc','__builtin_trunc%s(a)'),('nearest','__builtin_roundeven%s(a)'),('sqrt','__builtin_sqrt%s(a)')]
out=['typedef unsigned long long u64;','#define X(n) __attribute__((export_name(#n)))']
tab={}
def add(name,args,res,expr):
    ps=', '.join(f'{t} {v}' for t,v in zip(args,'abc'))
    out.append(f'X({name}) {res} {name}({ps}) {{ return {expr}; }}')
    tab[name]=([a for a in args],res)
def ty(c): return {'int':'i32','long long':'i64','float':'f32','double':'f64'}[c]
for n,e in I32: add('i32_'+n,['int','int'],'int',e)
for n,e in I32U: add('i32_'+n,['int'],'int',e)
for n,e in I64: add('i64_'+n,['long long','long long'],'long long' if n not in ('eq','ne','lt_s','lt_u','gt_s','gt_u','le_s','le_u','ge_s','ge_u') else 'int',e)
for n,e in I64U: add('i64_'+n,['long long'],'long long' if n not in ('eqz',) else 'int',e)
for t,suf,bits,tn in (('float','f',32,'f32'),('double','','64','f64')):
    for n,e in FB:
        if '%d' in e: e=e%(32 if tn=='f32' else 64)
        elif '%s' in e: e=e%suf
        add(f'{tn}_{n}',[t,t],t,e)
    for n,e in FC: add(f'{tn}_{n}',[t,t],'int',e)
    for n,e in FU:
        if '%s' in e: e=e%suf
        add(f'{tn}_{n}',[t],t,e)
conv=[('wrap',['long long'],'int','(int)a'),('ext_s',['int'],'long long','(long long)a'),('ext_u',['int'],'long long','(long long)(unsigned)a'),
('demote',['double'],'float','(float)a'),('promote',['float'],'double','(double)a'),
('f64_from_i32_s',['int'],'double','(double)a'),('f64_from_i32_u',['int'],'double','(double)(unsigned)a'),
('f64_from_i64_s',['long long'],'double','(double)a'),('f64_from_i64_u',['long long'],'double','(double)(u64)a'),
('f32_from_i32_s',['int'],'float','(float)a'),('f32_from_i32_u',['int'],'float','(float)(unsigned)a'),
('f32_from_i64_s',['long long'],'float','(float)a'),('f32_from_i64_u',['long long'],'float','(float)(u64)a'),
('sat_i32_f64_s',['double'],'int','__builtin_wasm_trunc_saturate_s_i32_f64(a)'),('sat_i32_f64_u',['double'],'int','__builtin_wasm_trunc_saturate_u_i32_f64(a)'),
('sat_i64_f64_s',['double'],'long long','__builtin_wasm_trunc_saturate_s_i64_f64(a)'),('sat_i64_f64_u',['double'],'long long','__builtin_wasm_trunc_saturate_u_i64_f64(a)'),
('sat_i32_f32_s',['float'],'int','__builtin_wasm_trunc_saturate_s_i32_f32(a)'),('sat_i32_f32_u',['float'],'int','__builtin_wasm_trunc_saturate_u_i32_f32(a)'),
('sat_i64_f32_s',['float'],'long long','__builtin_wasm_trunc_saturate_s_i64_f32(a)'),('sat_i64_f32_u',['float'],'long long','__builtin_wasm_trunc_saturate_u_i64_f32(a)'),
('bits_f32',['float'],'int','__builtin_bit_cast(int,a)'),('bits_f64',['double'],'long long','__builtin_bit_cast(long long,a)'),
('f32_bits',['int'],'float','__builtin_bit_cast(float,a)'),('f64_bits',['long long'],'double','__builtin_bit_cast(double,a)')]
for n,a,r,e in conv: add('conv_'+n,a,r,e)
# programs: control flow, memory, recursion, tables
out.append(r'''
static int fibr(int n){ return n<2?n:fibr(n-1)+fibr(n-2); }
X(prog_fib) int prog_fib(int n){ return fibr(n); }
X(prog_collatz) int prog_collatz(int n){ int s=0; unsigned long long x=n; while(x!=1 && s<1000){ x = (x&1)? 3*x+1 : x/2; s++; } return s; }
X(prog_gcd) int prog_gcd(int a,int b){ while(b){ int t=a%b; a=b; b=t; } return a; }
X(prog_sw) int prog_sw(int n){ switch(n&15){ case 0:return 10;case 1:return 21;case 2:return 32;case 3:return 43;case 4:return 54;case 5:return 65;case 6:return 76;case 7:return 87;case 8:return 98;case 9:return 109;default:return -n; } }
static int buf[64];
X(prog_sort) int prog_sort(int seed){ unsigned s=seed; for(int i=0;i<64;i++){ s=s*1103515245u+12345u; buf[i]=(int)(s>>8)%1000; }
  for(int i=1;i<64;i++){ int v=buf[i],j=i-1; while(j>=0&&buf[j]>v){ buf[j+1]=buf[j]; j--; } buf[j+1]=v; }
  int h=0; for(int i=0;i<64;i++) h=h*31+buf[i]; return h; }
static char text[128];
X(prog_mem) int prog_mem(int n){ for(int i=0;i<128;i++) text[i]=(char)(i*n); __builtin_memcpy(text+64,text,32); __builtin_memset(text+100,7,10); int h=0; for(int i=0;i<128;i++) h=h*17+text[i]; return h; }
typedef int (*fn)(int);
static int f1(int x){return x+1;} static int f2(int x){return x*2;} static int f3(int x){return -x;}
X(prog_indirect) int prog_indirect(int n){ static fn t[3]={f1,f2,f3}; int a=n; for(int i=0;i<5;i++) a=t[(a&3)%3](a); return a; }
X(prog_float) double prog_float(int n){ double s=0; for(int i=1;i<=n;i++) s+=1.0/((double)i*i); return s; }
X(prog_mixed) long long prog_mixed(int n){ long long h=1469598103934665603LL; for(int i=0;i<n;i++){ h^=(long long)i; h*=1099511628211LL; h=(h<<5)|(unsigned long long)h>>59; } return h; }
''')
tab.update({'prog_fib':(['int'],'int'),'prog_collatz':(['int'],'int'),'prog_gcd':(['int','int'],'int'),'prog_sw':(['int'],'int'),
 'prog_sort':(['int'],'int'),'prog_mem':(['int'],'int'),'prog_indirect':(['int'],'int'),'prog_float':(['int'],'double'),'prog_mixed':(['int'],'long long')})
open('ops.c','w').write('\n'.join(out)+'\n')
m={'int':'i32','long long':'i64','float':'f32','double':'f64'}
open('table.txt','w').write('\n'.join(f"{n} {' '.join(m[a] for a in args)} -> {m[r]}" for n,(args,r) in tab.items())+'\n')
print(len(tab),'functions')
