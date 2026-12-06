/* answers pass and puts the request it received into `detail`, escaped */
#include "common.h"
__attribute__((export_name("eval"))) u64 eval(const char *in, u32 len) {
	u32 o = put(0, "status \"pass\"\ndetail \"");
	for (u32 i = 0; i < len && o + 4 < sizeof out; i++) {
		char c = in[i];
		if (c == '"') { out[o++] = '\\'; out[o++] = '"'; }
		else if (c == '\\') { out[o++] = '\\'; out[o++] = '\\'; }
		else if (c == '\n') { out[o++] = '\\'; out[o++] = 'n'; }
		else out[o++] = c;
	}
	o = put(o, "\"\n");
	return answer(o);
}
