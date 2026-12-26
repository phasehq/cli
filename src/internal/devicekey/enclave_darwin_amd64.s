// Trampolines to the two libSystem functions the Secure Enclave code needs,
// in the form golang.org/x/sys/unix uses on macOS. No cgo is involved.
#include "textflag.h"

TEXT phase_devicekey_dlopen_trampoline<>(SB),NOSPLIT,$0-0
	JMP	phase_devicekey_dlopen(SB)
GLOBL	·dlopenTrampolineAddr(SB), RODATA, $8
DATA	·dlopenTrampolineAddr(SB)/8, $phase_devicekey_dlopen_trampoline<>(SB)

TEXT phase_devicekey_dlsym_trampoline<>(SB),NOSPLIT,$0-0
	JMP	phase_devicekey_dlsym(SB)
GLOBL	·dlsymTrampolineAddr(SB), RODATA, $8
DATA	·dlsymTrampolineAddr(SB)/8, $phase_devicekey_dlsym_trampoline<>(SB)
