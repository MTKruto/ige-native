// AES-256-IGE for x86-64: SysV (Linux/macOS) and Microsoft x64 (Windows).
// AES-NI + SSE2 only. No AVX, lookup tables, or secret-dependent branches.
#include "platform.inc"

#ifdef _WIN32
#define FRAME 424
#else
#define FRAME 248
#endif

#ifdef __APPLE__
	.build_version macos, 11, 0
#endif
	.text

// A parallel XOR prefix updates all four words in six SSE2 instructions.
	.macro prefix value
	movdqa \value, %xmm3
	pslldq $4, %xmm3
	pxor %xmm3, \value
	movdqa \value, %xmm3
	pslldq $8, %xmm3
	pxor %xmm3, \value
	pxor %xmm2, \value
	.endm

	.macro expand_pair rcon, offset, last=0
	aeskeygenassist $\rcon, %xmm1, %xmm2
	pshufd $255, %xmm2, %xmm2
	prefix %xmm0
	movdqa %xmm0, \offset(%rsp)
	.if !\last
	aeskeygenassist $0, %xmm0, %xmm2
	pshufd $170, %xmm2, %xmm2
	prefix %xmm1
	movdqa %xmm1, (\offset+16)(%rsp)
	.endif
	.endm

	.globl SYM(mtkruto_ige_abi_version)
#ifdef __ELF__
	.type SYM(mtkruto_ige_abi_version), @function
#endif
	.p2align 4
SYM(mtkruto_ige_abi_version):
	.cfi_startproc
	movl $1, %eax
	ret
	.cfi_endproc

// Cache CPUID: 0 = unknown, 1 = absent, 2 = present. Aligned word accesses
// are atomic; concurrent initial probes publish the same immutable capability.
	.globl SYM(mtkruto_ige256_supported)
#ifdef __ELF__
	.type SYM(mtkruto_ige256_supported), @function
#endif
	.p2align 4
SYM(mtkruto_ige256_supported):
Lsupported:
	.cfi_startproc
	movl Lcpu_caps(%rip), %eax
	testl %eax, %eax
	jz Lprobe_cpu
	subl $1, %eax
	ret
	.cfi_endproc

// Preserve every argument register. The transform calls this before using AES.
	.p2align 4
#ifdef _WIN32
	.seh_proc Lprobe_cpu
#endif
Lprobe_cpu:
	.cfi_startproc
	pushq %rbx
	.cfi_def_cfa_offset 16
	.cfi_offset %rbx, -16
#ifdef _WIN32
	.seh_pushreg %rbx
#endif
	pushq %rcx
	.cfi_def_cfa_offset 24
#ifdef _WIN32
	.seh_stackalloc 8
#endif
	pushq %rdx
	.cfi_def_cfa_offset 32
#ifdef _WIN32
	.seh_stackalloc 8
	.seh_endprologue
#endif
	movl $1, %eax
	cpuid
	shrl $25, %ecx
	andl $1, %ecx
	leal 1(%rcx), %eax
	movl %eax, Lcpu_caps(%rip)
	movl %ecx, %eax
	popq %rdx
	.cfi_def_cfa_offset 24
	popq %rcx
	.cfi_def_cfa_offset 16
	popq %rbx
	.cfi_def_cfa_offset 8
	.cfi_restore %rbx
	ret
	.cfi_endproc
#ifdef _WIN32
	.seh_endproc
#endif

	.globl SYM(mtkruto_ige256_encrypt)
#ifdef __ELF__
	.type SYM(mtkruto_ige256_encrypt), @function
#endif
	.p2align 4
SYM(mtkruto_ige256_encrypt):
	.cfi_startproc
	movl $1, %eax
	jmp Ltransform
	.cfi_endproc

	.globl SYM(mtkruto_ige256_decrypt)
#ifdef __ELF__
	.type SYM(mtkruto_ige256_decrypt), @function
#endif
	.p2align 4
SYM(mtkruto_ige256_decrypt):
	.cfi_startproc
	xorl %eax, %eax
	jmp Ltransform
	.cfi_endproc

	.p2align 4
#ifdef _WIN32
	.seh_proc Ltransform
#endif
Ltransform:
	.cfi_startproc
	subq $FRAME, %rsp
	.cfi_def_cfa_offset FRAME+8
#ifdef _WIN32
	.seh_stackalloc FRAME
	// XMM6-XMM15 are nonvolatile under the Microsoft ABI.
	movaps %xmm6, 256(%rsp)
	.seh_savexmm %xmm6, 256
	movaps %xmm7, 272(%rsp)
	.seh_savexmm %xmm7, 272
	movaps %xmm8, 288(%rsp)
	.seh_savexmm %xmm8, 288
	movaps %xmm9, 304(%rsp)
	.seh_savexmm %xmm9, 304
	movaps %xmm10, 320(%rsp)
	.seh_savexmm %xmm10, 320
	movaps %xmm11, 336(%rsp)
	.seh_savexmm %xmm11, 336
	movaps %xmm12, 352(%rsp)
	.seh_savexmm %xmm12, 352
	movaps %xmm13, 368(%rsp)
	.seh_savexmm %xmm13, 368
	movaps %xmm14, 384(%rsp)
	.seh_savexmm %xmm14, 384
	movaps %xmm15, 400(%rsp)
	.seh_savexmm %xmm15, 400
	.seh_endprologue
#endif
	movl %eax, 240(%rsp)
#ifdef _WIN32
	testq %rcx, %rcx
	jz Linvalid_argument
	testq %rdx, %rdx
	jz Linvalid_argument
	testq %r9, %r9
	jz Linvalid_argument
	cmpq $0, (FRAME+40)(%rsp)
	je Linvalid_argument
	testl %r8d, %r8d
	jz Linvalid_length
	testl $15, %r8d
	jnz Linvalid_length
#else
	testq %rdi, %rdi
	jz Linvalid_argument
	testq %rsi, %rsi
	jz Linvalid_argument
	testq %rcx, %rcx
	jz Linvalid_argument
	testq %r8, %r8
	jz Linvalid_argument
	testl %edx, %edx
	jz Linvalid_length
	testl $15, %edx
	jnz Linvalid_length
#endif
	call Lsupported
	testl %eax, %eax
	jz Lunsupported

	// Normalize the two ABIs to r10=input, r11=output, ecx=remaining,
	// rax=key, rdx=IV. All are caller-saved on both platforms.
#ifdef _WIN32
	movq %rcx, %r10
	movq %rdx, %r11
	movq %r9, %rax
	movl %r8d, %ecx
	movq (FRAME+40)(%rsp), %rdx
#else
	movq %rdi, %r10
	movq %rsi, %r11
	movq %rcx, %rax
	movl %edx, %ecx
	movq %r8, %rdx
#endif
	movdqu (%rax), %xmm0
	movdqu 16(%rax), %xmm1
	movdqa %xmm0, 0(%rsp)
	movdqa %xmm1, 16(%rsp)
	expand_pair 1, 32
	expand_pair 2, 64
	expand_pair 4, 96
	expand_pair 8, 128
	expand_pair 16, 160
	expand_pair 32, 192
	expand_pair 64, 224, 1

	// Keep all thirteen middle keys resident. Reuse the old K1 stack slot
	// for K0 XOR K14, allowing the input and next final-round mask to share
	// a register without an extra copy or a key load inside the AES chain.
	movdqa 16(%rsp), %xmm3
	movdqa 32(%rsp), %xmm4
	movdqa 48(%rsp), %xmm5
	movdqa 64(%rsp), %xmm6
	movdqa 80(%rsp), %xmm7
	movdqa 96(%rsp), %xmm8
	movdqa 112(%rsp), %xmm9
	movdqa 128(%rsp), %xmm10
	movdqa 144(%rsp), %xmm11
	movdqa 160(%rsp), %xmm12
	movdqa 176(%rsp), %xmm13
	movdqa 192(%rsp), %xmm14
	movdqa 208(%rsp), %xmm15
	movdqa 0(%rsp), %xmm1
	pxor 224(%rsp), %xmm1
	movdqa %xmm1, 16(%rsp)
	cmpl $0, 240(%rsp)
	je Ldecrypt_setup

	movdqu (%rdx), %xmm0
	movdqu 16(%rdx), %xmm2
	pxor 224(%rsp), %xmm2
	.p2align 4
Lencrypt_loop:
	movdqu (%r10), %xmm1
	pxor 0(%rsp), %xmm1
	pxor %xmm1, %xmm0
	aesenc %xmm3, %xmm0
	aesenc %xmm4, %xmm0
	aesenc %xmm5, %xmm0
	aesenc %xmm6, %xmm0
	aesenc %xmm7, %xmm0
	aesenc %xmm8, %xmm0
	aesenc %xmm9, %xmm0
	aesenc %xmm10, %xmm0
	aesenc %xmm11, %xmm0
	aesenc %xmm12, %xmm0
	aesenc %xmm13, %xmm0
	aesenc %xmm14, %xmm0
	aesenc %xmm15, %xmm0
	// Fold the IGE output XOR into AESENCLAST's round key.
	aesenclast %xmm2, %xmm0
	movdqu %xmm0, (%r11)
	movdqa %xmm1, %xmm2
	pxor 16(%rsp), %xmm2
	addq $16, %r10
	addq $16, %r11
	subl $16, %ecx
	jnz Lencrypt_loop
	xorl %eax, %eax
	jmp Lreturn

Ldecrypt_setup:
	aesimc %xmm3, %xmm3
	aesimc %xmm4, %xmm4
	aesimc %xmm5, %xmm5
	aesimc %xmm6, %xmm6
	aesimc %xmm7, %xmm7
	aesimc %xmm8, %xmm8
	aesimc %xmm9, %xmm9
	aesimc %xmm10, %xmm10
	aesimc %xmm11, %xmm11
	aesimc %xmm12, %xmm12
	aesimc %xmm13, %xmm13
	aesimc %xmm14, %xmm14
	aesimc %xmm15, %xmm15
	movdqu 16(%rdx), %xmm0
	movdqu (%rdx), %xmm2
	pxor 0(%rsp), %xmm2
	.p2align 4
Ldecrypt_loop:
	movdqu (%r10), %xmm1
	pxor 224(%rsp), %xmm1
	pxor %xmm1, %xmm0
	aesdec %xmm15, %xmm0
	aesdec %xmm14, %xmm0
	aesdec %xmm13, %xmm0
	aesdec %xmm12, %xmm0
	aesdec %xmm11, %xmm0
	aesdec %xmm10, %xmm0
	aesdec %xmm9, %xmm0
	aesdec %xmm8, %xmm0
	aesdec %xmm7, %xmm0
	aesdec %xmm6, %xmm0
	aesdec %xmm5, %xmm0
	aesdec %xmm4, %xmm0
	aesdec %xmm3, %xmm0
	aesdeclast %xmm2, %xmm0
	movdqu %xmm0, (%r11)
	movdqa %xmm1, %xmm2
	pxor 16(%rsp), %xmm2
	addq $16, %r10
	addq $16, %r11
	subl $16, %ecx
	jnz Ldecrypt_loop
	xorl %eax, %eax
	jmp Lreturn

Linvalid_argument:
	movl $-1, %eax
	jmp Lreturn
Linvalid_length:
	movl $-2, %eax
	jmp Lreturn
Lunsupported:
	movl $-3, %eax
Lreturn:
#ifdef _WIN32
	movaps 256(%rsp), %xmm6
	movaps 272(%rsp), %xmm7
	movaps 288(%rsp), %xmm8
	movaps 304(%rsp), %xmm9
	movaps 320(%rsp), %xmm10
	movaps 336(%rsp), %xmm11
	movaps 352(%rsp), %xmm12
	movaps 368(%rsp), %xmm13
	movaps 384(%rsp), %xmm14
	movaps 400(%rsp), %xmm15
#endif
	addq $FRAME, %rsp
	.cfi_def_cfa_offset 8
	ret
	.cfi_endproc
#ifdef _WIN32
	.seh_endproc
	.section .drectve,"yn"
	.ascii " /EXPORT:mtkruto_ige_abi_version /EXPORT:mtkruto_ige256_supported /EXPORT:mtkruto_ige256_encrypt /EXPORT:mtkruto_ige256_decrypt"
#endif

	.data
	.p2align 2
Lcpu_caps:
	.long 0
#ifdef __APPLE__
.subsections_via_symbols
#elif !defined(_WIN32)
	.section .note.GNU-stack,"",@progbits
#endif
