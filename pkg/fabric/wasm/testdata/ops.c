typedef unsigned long long u64;
#define X(n) __attribute__((export_name(#n)))
X(i32_add) int i32_add(int a, int b) { return a+b; }
X(i32_sub) int i32_sub(int a, int b) { return a-b; }
X(i32_mul) int i32_mul(int a, int b) { return a*b; }
X(i32_div_s) int i32_div_s(int a, int b) { return a/b; }
X(i32_div_u) int i32_div_u(int a, int b) { return (int)((unsigned)a/(unsigned)b); }
X(i32_rem_s) int i32_rem_s(int a, int b) { return a%b; }
X(i32_rem_u) int i32_rem_u(int a, int b) { return (int)((unsigned)a%(unsigned)b); }
X(i32_and) int i32_and(int a, int b) { return a&b; }
X(i32_or) int i32_or(int a, int b) { return a|b; }
X(i32_xor) int i32_xor(int a, int b) { return a^b; }
X(i32_shl) int i32_shl(int a, int b) { return a<<(b&31); }
X(i32_shr_s) int i32_shr_s(int a, int b) { return a>>(b&31); }
X(i32_shr_u) int i32_shr_u(int a, int b) { return (int)((unsigned)a>>(b&31)); }
X(i32_rotl) int i32_rotl(int a, int b) { return (int)__builtin_rotateleft32((unsigned)a,(unsigned)b); }
X(i32_rotr) int i32_rotr(int a, int b) { return (int)__builtin_rotateright32((unsigned)a,(unsigned)b); }
X(i32_eq) int i32_eq(int a, int b) { return a==b; }
X(i32_ne) int i32_ne(int a, int b) { return a!=b; }
X(i32_lt_s) int i32_lt_s(int a, int b) { return a<b; }
X(i32_lt_u) int i32_lt_u(int a, int b) { return (unsigned)a<(unsigned)b; }
X(i32_gt_s) int i32_gt_s(int a, int b) { return a>b; }
X(i32_gt_u) int i32_gt_u(int a, int b) { return (unsigned)a>(unsigned)b; }
X(i32_le_s) int i32_le_s(int a, int b) { return a<=b; }
X(i32_le_u) int i32_le_u(int a, int b) { return (unsigned)a<=(unsigned)b; }
X(i32_ge_s) int i32_ge_s(int a, int b) { return a>=b; }
X(i32_ge_u) int i32_ge_u(int a, int b) { return (unsigned)a>=(unsigned)b; }
X(i32_clz) int i32_clz(int a) { return a?__builtin_clz(a):32; }
X(i32_ctz) int i32_ctz(int a) { return a?__builtin_ctz(a):32; }
X(i32_popcnt) int i32_popcnt(int a) { return __builtin_popcount(a); }
X(i32_eqz) int i32_eqz(int a) { return a==0; }
X(i32_ext8) int i32_ext8(int a) { return (signed char)a; }
X(i32_ext16) int i32_ext16(int a) { return (short)a; }
X(i64_add) long long i64_add(long long a, long long b) { return a+b; }
X(i64_sub) long long i64_sub(long long a, long long b) { return a-b; }
X(i64_mul) long long i64_mul(long long a, long long b) { return a*b; }
X(i64_div_s) long long i64_div_s(long long a, long long b) { return a/b; }
X(i64_div_u) long long i64_div_u(long long a, long long b) { return (long long)((unsigned long long)a/(unsigned long long)b); }
X(i64_rem_s) long long i64_rem_s(long long a, long long b) { return a%b; }
X(i64_rem_u) long long i64_rem_u(long long a, long long b) { return (long long)((unsigned long long)a%(unsigned long long)b); }
X(i64_and) long long i64_and(long long a, long long b) { return a&b; }
X(i64_or) long long i64_or(long long a, long long b) { return a|b; }
X(i64_xor) long long i64_xor(long long a, long long b) { return a^b; }
X(i64_shl) long long i64_shl(long long a, long long b) { return a<<(b&63); }
X(i64_shr_s) long long i64_shr_s(long long a, long long b) { return a>>(b&63); }
X(i64_shr_u) long long i64_shr_u(long long a, long long b) { return (long long)((unsigned long long)a>>(b&63)); }
X(i64_rotl) long long i64_rotl(long long a, long long b) { return (long long)__builtin_rotateleft64((unsigned long long)a,(unsigned long long)b); }
X(i64_rotr) long long i64_rotr(long long a, long long b) { return (long long)__builtin_rotateright64((unsigned long long)a,(unsigned long long)b); }
X(i64_eq) int i64_eq(long long a, long long b) { return a==b; }
X(i64_ne) int i64_ne(long long a, long long b) { return a!=b; }
X(i64_lt_s) int i64_lt_s(long long a, long long b) { return a<b; }
X(i64_lt_u) int i64_lt_u(long long a, long long b) { return (unsigned long long)a<(unsigned long long)b; }
X(i64_gt_s) int i64_gt_s(long long a, long long b) { return a>b; }
X(i64_gt_u) int i64_gt_u(long long a, long long b) { return (unsigned long long)a>(unsigned long long)b; }
X(i64_le_s) int i64_le_s(long long a, long long b) { return a<=b; }
X(i64_le_u) int i64_le_u(long long a, long long b) { return (unsigned long long)a<=(unsigned long long)b; }
X(i64_ge_s) int i64_ge_s(long long a, long long b) { return a>=b; }
X(i64_ge_u) int i64_ge_u(long long a, long long b) { return (unsigned long long)a>=(unsigned long long)b; }
X(i64_clz) long long i64_clz(long long a) { return a?__builtin_clzll(a):64; }
X(i64_ctz) long long i64_ctz(long long a) { return a?__builtin_ctzll(a):64; }
X(i64_popcnt) long long i64_popcnt(long long a) { return __builtin_popcountll(a); }
X(i64_eqz) int i64_eqz(long long a) { return a==0; }
X(i64_ext8) long long i64_ext8(long long a) { return (signed char)a; }
X(i64_ext16) long long i64_ext16(long long a) { return (short)a; }
X(i64_ext32) long long i64_ext32(long long a) { return (int)a; }
X(f32_add) float f32_add(float a, float b) { return a+b; }
X(f32_sub) float f32_sub(float a, float b) { return a-b; }
X(f32_mul) float f32_mul(float a, float b) { return a*b; }
X(f32_div) float f32_div(float a, float b) { return a/b; }
X(f32_min) float f32_min(float a, float b) { return __builtin_wasm_min_f32(a,b); }
X(f32_max) float f32_max(float a, float b) { return __builtin_wasm_max_f32(a,b); }
X(f32_copysign) float f32_copysign(float a, float b) { return __builtin_copysignf(a,b); }
X(f32_eq) int f32_eq(float a, float b) { return a==b; }
X(f32_ne) int f32_ne(float a, float b) { return a!=b; }
X(f32_lt) int f32_lt(float a, float b) { return a<b; }
X(f32_gt) int f32_gt(float a, float b) { return a>b; }
X(f32_le) int f32_le(float a, float b) { return a<=b; }
X(f32_ge) int f32_ge(float a, float b) { return a>=b; }
X(f32_abs) float f32_abs(float a) { return __builtin_fabsf(a); }
X(f32_neg) float f32_neg(float a) { return -a; }
X(f32_ceil) float f32_ceil(float a) { return __builtin_ceilf(a); }
X(f32_floor) float f32_floor(float a) { return __builtin_floorf(a); }
X(f32_trunc) float f32_trunc(float a) { return __builtin_truncf(a); }
X(f32_nearest) float f32_nearest(float a) { return __builtin_roundevenf(a); }
X(f32_sqrt) float f32_sqrt(float a) { return __builtin_sqrtf(a); }
X(f64_add) double f64_add(double a, double b) { return a+b; }
X(f64_sub) double f64_sub(double a, double b) { return a-b; }
X(f64_mul) double f64_mul(double a, double b) { return a*b; }
X(f64_div) double f64_div(double a, double b) { return a/b; }
X(f64_min) double f64_min(double a, double b) { return __builtin_wasm_min_f64(a,b); }
X(f64_max) double f64_max(double a, double b) { return __builtin_wasm_max_f64(a,b); }
X(f64_copysign) double f64_copysign(double a, double b) { return __builtin_copysign(a,b); }
X(f64_eq) int f64_eq(double a, double b) { return a==b; }
X(f64_ne) int f64_ne(double a, double b) { return a!=b; }
X(f64_lt) int f64_lt(double a, double b) { return a<b; }
X(f64_gt) int f64_gt(double a, double b) { return a>b; }
X(f64_le) int f64_le(double a, double b) { return a<=b; }
X(f64_ge) int f64_ge(double a, double b) { return a>=b; }
X(f64_abs) double f64_abs(double a) { return __builtin_fabs(a); }
X(f64_neg) double f64_neg(double a) { return -a; }
X(f64_ceil) double f64_ceil(double a) { return __builtin_ceil(a); }
X(f64_floor) double f64_floor(double a) { return __builtin_floor(a); }
X(f64_trunc) double f64_trunc(double a) { return __builtin_trunc(a); }
X(f64_nearest) double f64_nearest(double a) { return __builtin_roundeven(a); }
X(f64_sqrt) double f64_sqrt(double a) { return __builtin_sqrt(a); }
X(conv_wrap) int conv_wrap(long long a) { return (int)a; }
X(conv_ext_s) long long conv_ext_s(int a) { return (long long)a; }
X(conv_ext_u) long long conv_ext_u(int a) { return (long long)(unsigned)a; }
X(conv_demote) float conv_demote(double a) { return (float)a; }
X(conv_promote) double conv_promote(float a) { return (double)a; }
X(conv_f64_from_i32_s) double conv_f64_from_i32_s(int a) { return (double)a; }
X(conv_f64_from_i32_u) double conv_f64_from_i32_u(int a) { return (double)(unsigned)a; }
X(conv_f64_from_i64_s) double conv_f64_from_i64_s(long long a) { return (double)a; }
X(conv_f64_from_i64_u) double conv_f64_from_i64_u(long long a) { return (double)(u64)a; }
X(conv_f32_from_i32_s) float conv_f32_from_i32_s(int a) { return (float)a; }
X(conv_f32_from_i32_u) float conv_f32_from_i32_u(int a) { return (float)(unsigned)a; }
X(conv_f32_from_i64_s) float conv_f32_from_i64_s(long long a) { return (float)a; }
X(conv_f32_from_i64_u) float conv_f32_from_i64_u(long long a) { return (float)(u64)a; }
X(conv_sat_i32_f64_s) int conv_sat_i32_f64_s(double a) { return __builtin_wasm_trunc_saturate_s_i32_f64(a); }
X(conv_sat_i32_f64_u) int conv_sat_i32_f64_u(double a) { return __builtin_wasm_trunc_saturate_u_i32_f64(a); }
X(conv_sat_i64_f64_s) long long conv_sat_i64_f64_s(double a) { return __builtin_wasm_trunc_saturate_s_i64_f64(a); }
X(conv_sat_i64_f64_u) long long conv_sat_i64_f64_u(double a) { return __builtin_wasm_trunc_saturate_u_i64_f64(a); }
X(conv_sat_i32_f32_s) int conv_sat_i32_f32_s(float a) { return __builtin_wasm_trunc_saturate_s_i32_f32(a); }
X(conv_sat_i32_f32_u) int conv_sat_i32_f32_u(float a) { return __builtin_wasm_trunc_saturate_u_i32_f32(a); }
X(conv_sat_i64_f32_s) long long conv_sat_i64_f32_s(float a) { return __builtin_wasm_trunc_saturate_s_i64_f32(a); }
X(conv_sat_i64_f32_u) long long conv_sat_i64_f32_u(float a) { return __builtin_wasm_trunc_saturate_u_i64_f32(a); }
X(conv_bits_f32) int conv_bits_f32(float a) { return __builtin_bit_cast(int,a); }
X(conv_bits_f64) long long conv_bits_f64(double a) { return __builtin_bit_cast(long long,a); }
X(conv_f32_bits) float conv_f32_bits(int a) { return __builtin_bit_cast(float,a); }
X(conv_f64_bits) double conv_f64_bits(long long a) { return __builtin_bit_cast(double,a); }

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

