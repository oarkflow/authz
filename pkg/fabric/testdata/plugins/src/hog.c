/* tries to take more memory than the host allows, then answers */
#include "common.h"
__attribute__((export_name("eval"))) u64 eval(const char *in, u32 len) {
	int got = __builtin_wasm_memory_grow(0, 4000);
	u32 o = put(0, got < 0 ? "status \"pass\"\ndetail \"memory was refused\"\n" : "status \"fail\"\ndetail \"memory was granted\"\n");
	return answer(o);
}
