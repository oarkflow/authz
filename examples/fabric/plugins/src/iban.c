/* A fabric plugin in C: validates an IBAN (ISO 13616 mod-97 checksum).
 *
 * The host passes the request as BCL text and expects BCL text back:
 *
 *   input  { account "DE89 3704 0044 0532 0130 00" }
 *   config { country "DE" }                      (optional)
 *
 *   status "pass" | "fail"
 *   detail "..."
 *
 * ABI: export memory, alloc(size) and eval(ptr, len) -> (out_ptr << 32 | out_len).
 *
 * Build (any wasm32 C toolchain works; this is zig's):
 *   zig cc -target wasm32-freestanding -O2 -nostdlib -Wl,--no-entry \
 *       -Wl,--export=alloc -Wl,--export=eval -Wl,-z,stack-size=8192 \
 *       -o iban.wasm iban.c
 *
 * (The linker's default stack is 1 MiB; a small stack keeps the module within
 * the few pages of memory the plugin block allows. Then record the digest:
 * shasum -a 256 iban.wasm, and put it in `sha256` in plugins.bcl.)
 */
typedef unsigned int u32;
typedef unsigned long long u64;

static unsigned char heap[16384];
static u32 used;
static char out[512];

__attribute__((export_name("alloc"))) u32 alloc(u32 n) {
	used = (used + 7) & ~7u;
	if (used + n > sizeof heap) return 0;
	u32 p = used;
	used += n;
	return (u32)(unsigned long)&heap[p];
}

/* find `key "` in text and copy the quoted value into dst (max n-1 bytes) */
static int field(const char *text, u32 len, const char *key, char *dst, u32 n) {
	u32 k = 0;
	while (key[k]) k++;
	for (u32 i = 0; i + k + 2 <= len; i++) {
		u32 j = 0;
		while (j < k && text[i + j] == key[j]) j++;
		if (j == k && text[i + k] == ' ' && text[i + k + 1] == '"' && (i == 0 || text[i - 1] == ' ' || text[i - 1] == '\n' || text[i - 1] == '\t')) {
			u32 s = i + k + 2, d = 0;
			while (s < len && text[s] != '"' && d + 1 < n) dst[d++] = text[s++];
			dst[d] = 0;
			return 1;
		}
	}
	return 0;
}

static u64 emit(const char *status, const char *detail) {
	u32 o = 0;
	const char *parts[] = {"status \"", status, "\"\ndetail \"", detail, "\"\n"};
	for (int p = 0; p < 5; p++)
		for (const char *c = parts[p]; *c && o + 1 < sizeof out; c++) out[o++] = *c;
	return ((u64)(unsigned long)out << 32) | o;
}

__attribute__((export_name("eval"))) u64 eval(const char *in, u32 len) {
	char raw[64], country[8], iban[64];
	if (!field(in, len, "account", raw, sizeof raw)) return emit("unknown", "no account was given");
	u32 n = 0;
	for (u32 i = 0; raw[i]; i++) {
		char c = raw[i];
		if (c == ' ') continue;
		if (c >= 'a' && c <= 'z') c -= 32;
		if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z'))) return emit("fail", "the account contains a character that is not allowed in an IBAN");
		iban[n++] = c;
	}
	iban[n] = 0;
	if (n < 15 || n > 34) return emit("fail", "an IBAN has 15 to 34 characters");
	if (field(in, len, "country", country, sizeof country) && (iban[0] != country[0] || iban[1] != country[1]))
		return emit("fail", "the IBAN belongs to another country than the policy requires");
	u32 rem = 0;
	for (u32 i = 0; i < n; i++) {
		char c = iban[(i + 4) % n];
		if (c >= '0' && c <= '9') rem = (rem * 10 + (c - '0')) % 97;
		else rem = (rem * 100 + (c - 'A' + 10)) % 97;
	}
	return rem == 1 ? emit("pass", "the IBAN checksum is valid") : emit("fail", "the IBAN checksum does not match");
}
