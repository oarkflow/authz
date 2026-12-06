/* answers with text that is not a valid decision: the mode is picked by the request's `mode` config */
#include "common.h"
static int has(const char *in, u32 len, const char *needle) {
	u32 k = 0;
	while (needle[k]) k++;
	for (u32 i = 0; i + k <= len; i++) {
		u32 j = 0;
		while (j < k && in[i + j] == needle[j]) j++;
		if (j == k) return 1;
	}
	return 0;
}
__attribute__((export_name("eval"))) u64 eval(const char *in, u32 len) {
	u32 o = 0;
	if (has(in, len, "mode \"status\"")) o = put(0, "status \"maybe\"\n");
	else if (has(in, len, "mode \"syntax\"")) o = put(0, "status \"pass\" {{{ not bcl\n");
	else if (has(in, len, "mode \"empty\"")) o = 0;
	else if (has(in, len, "mode \"pointer\"")) return ((u64)0x7fffff00u << 32) | 16;
	else if (has(in, len, "mode \"obligation\"")) o = put(0, "status \"pass\"\nobligations [\"audit\"]\n");
	else o = put(0, "status \"fail\"\ndetail \"plain\"\nhint \"try again\"\n");
	return answer(o);
}
