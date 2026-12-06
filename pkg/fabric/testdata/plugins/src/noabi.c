/* a valid module that does not follow the plugin ABI */
__attribute__((export_name("foo"))) int foo(void) { return 1; }
