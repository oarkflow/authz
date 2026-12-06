#include "common.h"
__attribute__((export_name("eval"))) u64 eval(const char *in, u32 len) {
	volatile u32 x = 0;
	for (;;) x++;
	return 0;
}
