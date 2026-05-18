#ifndef OBFUSHEADER_H
#define OBFUSHEADER_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus

extern "C" long syscall(long Number, ...);

#define OBFKEY_BASE 0x5A
#define OBFKEY_MOD  13

template <size_t N>
struct ObfData {
	char D[N];
	constexpr ObfData(const char (&S)[N]) : D{} {
		for (size_t I = 0; I < N; I++)
			D[I] = S[I] ^ (uint8_t)(OBFKEY_BASE + (I % OBFKEY_MOD));
	}
};

static void ObfDeobf(char *Out, const char *In, size_t Len) {
	for (size_t I = 0; I < Len; I++)
		Out[I] = In[I] ^ (uint8_t)(OBFKEY_BASE + (I % OBFKEY_MOD));
}

#define OBFSTR(S) ([]() -> const char* { \
	constexpr ObfData<sizeof(S)> _C(S); \
	static thread_local char _D[sizeof(S)]; \
	ObfDeobf(_D, _C.D, sizeof(S)); \
	_D[sizeof(S)-1] = 0; \
	return _D; \
}())

#define _NR_openat  56
#define _NR_close   57
#define _NR_read    63
#define _NR_write   64
#define _NR_prctl   167
#define _NR_faccessat 48

static inline int CheckTraced(void) {
	const char *P = OBFSTR("/proc/self/status");
	long Fd = syscall(_NR_openat, -100, P, 0, 0);
	if (Fd < 0) return 0;
	char B[512];
	long N = syscall(_NR_read, Fd, B, sizeof(B) - 1);
	syscall(_NR_close, Fd);
	if (N <= 0) return 0;
	B[N] = 0;
	char *S = B;
	while (*S) {
		if (S[0] == 'T' && S[1] == 'r' && S[2] == 'a' && S[3] == 'c' &&
		    S[4] == 'e' && S[5] == 'r' && S[6] == 'P' && S[7] == 'i' &&
		    S[8] == 'd' && S[9] == ':') {
			char *V = S + 10;
			while (*V == ' ' || *V == '\t') V++;
			if (*V != '0' && *V >= '0' && *V <= '9') return 1;
			return 0;
		}
		while (*S && *S != '\n') S++;
		if (*S) S++;
	}
	return 0;
}

static inline void PtraceBlock(void) {
	syscall(_NR_prctl, 4, 0, 0, 0, 0);
}

static inline void WipeCmdline(void) {
	const char *P = OBFSTR("/proc/self/cmdline");
	long Fd = syscall(_NR_openat, -100, P, 1|512, 0);
	if (Fd >= 0) { syscall(_NR_write, Fd, "\0", 1); syscall(_NR_close, Fd); }
}

static inline void RenameProcComm(void) {
	const char *P = OBFSTR("/proc/self/comm");
	long Fd = syscall(_NR_openat, -100, P, 1|512, 0);
	if (Fd >= 0) {
		const char *Nm = OBFSTR("surfaceflinger");
		long Len = 13;
		syscall(_NR_write, Fd, Nm, Len);
		syscall(_NR_close, Fd);
	}
}

static inline int IsVm(void) {
	const char *Qm = OBFSTR("/dev/qemu_pipe");
	if (syscall(_NR_faccessat, -100, Qm, 0, 0) == 0) return 1;
	const char *Qs = OBFSTR("/dev/socket/qemud");
	if (syscall(_NR_faccessat, -100, Qs, 0, 0) == 0) return 1;
	const char *Cpu = OBFSTR("/proc/cpuinfo");
	long Fd = syscall(_NR_openat, -100, Cpu, 0, 0);
	if (Fd >= 0) {
		char B[1024];
		long N = syscall(_NR_read, Fd, B, sizeof(B) - 1);
		syscall(_NR_close, Fd);
		if (N > 0) {
			B[N] = 0;
			for (long I = 0; I < N - 7; I++) {
				if (B[I] == 'G' && B[I+1] == 'o' && B[I+2] == 'l' &&
				    B[I+3] == 'd' && B[I+4] == 'f' && B[I+5] == 'i' &&
				    B[I+6] == 's' && B[I+7] == 'h') return 1;
			}
		}
	}
	return 0;
}

#else
#error "obfusheader.h requires C++"
#endif
#endif
