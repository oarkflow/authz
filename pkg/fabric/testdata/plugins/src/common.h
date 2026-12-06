/* shared by the test plugins: the alloc/eval ABI and a bump allocator */
typedef unsigned int u32;
typedef unsigned long long u64;
static unsigned char heap[1 << 16];
static u32 used;
static char out[1 << 15];
__attribute__((export_name("alloc"))) u32 alloc(u32 n) {
	used = (used + 7) & ~7u;
	if (used + n > sizeof heap) return 0;
	u32 p = used;
	used += n;
	return (u32)(unsigned long)&heap[p];
}
static u64 answer(u32 len) { return ((u64)(unsigned long)out << 32) | len; }
static u32 put(u32 o, const char *s) {
	while (*s && o + 1 < sizeof out) out[o++] = *s++;
	return o;
}
