// Symbol decoration shared by the assembly cores and ABI tests.
#ifdef __APPLE__
#define SYM(name) _##name
#else
#define SYM(name) name
#endif
