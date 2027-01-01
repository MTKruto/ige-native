// AES-256-IGE for x86-64: SysV (Linux/macOS) and Microsoft x64 (Windows).
// AES-NI + SSE2 only. No AVX, lookup tables, or secret-dependent branches.
#include "platform.inc"

#ifdef _WIN32
#define FRAME 232
#else
#define FRAME 56
#endif

#ifdef __APPLE__
	.build_version macos, 11, 0
#endif
	.text

// Expand directly into the destination round-key register. xmm1/xmm2 are
// scratch; older/newer remain available for the next half of the schedule.
	.macro expand_key dst, older, newer, rcon=0, shuffle=170
	aeskeygenassist $\rcon, \newer, %xmm2
	pshufd $\shuffle, %xmm2, %xmm2
	movdqa \older, %xmm1
	pslldq $4, %xmm1
	pxor \older, %xmm1
	movdqa %xmm1, \dst
	pslldq $8, %xmm1
	pxor %xmm1, \dst
	pxor %xmm2, \dst
	.endm

// Alternate input/mask registers between the two unrolled blocks. Folding
// the next mask into input removes the per-block register copy. Each input
// is loaded before its output is stored, including the final odd block.
	.macro transform_block input, mask, offset, decrypt=0
	movdqu \offset(%r10), \input
	.if \decrypt
	pxor 32(%rsp), \input
	.else
	pxor 0(%rsp), \input
	.endif
	pxor \input, %xmm0
	pxor 16(%rsp), \input
	.if \decrypt
	.irp key,15,14,13,12,11,10,9,8,7,6,5,4,3
	aesdec %xmm\key, %xmm0
	.endr
	aesdeclast \mask, %xmm0
	.else
	.irp key,3,4,5,6,7,8,9,10,11,12,13,14,15
	aesenc %xmm\key, %xmm0
	.endr
	aesenclast \mask, %xmm0
	.endif
	movdqu %xmm0, \offset(%r11)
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
	jmp Lvalidate
	.cfi_endproc

	.globl SYM(mtkruto_ige256_decrypt)
#ifdef __ELF__
	.type SYM(mtkruto_ige256_decrypt), @function
#endif
	.p2align 4
SYM(mtkruto_ige256_decrypt):
	.cfi_startproc
	xorl %eax, %eax
	jmp Lvalidate
	.cfi_endproc

	.p2align 4
Lvalidate:
	.cfi_startproc
#ifdef _WIN32
	testq %rcx, %rcx
	jz Linvalid_argument
	testq %rdx, %rdx
	jz Linvalid_argument
	testq %r9, %r9
	jz Linvalid_argument
	cmpq $0, 40(%rsp)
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
	jmp Ltransform
Linvalid_argument:
	movl $-1, %eax
	ret
Linvalid_length:
	movl $-2, %eax
	ret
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
	movaps %xmm6, 64(%rsp)
	.seh_savexmm %xmm6, 64
	movaps %xmm7, 80(%rsp)
	.seh_savexmm %xmm7, 80
	movaps %xmm8, 96(%rsp)
	.seh_savexmm %xmm8, 96
	movaps %xmm9, 112(%rsp)
	.seh_savexmm %xmm9, 112
	movaps %xmm10, 128(%rsp)
	.seh_savexmm %xmm10, 128
	movaps %xmm11, 144(%rsp)
	.seh_savexmm %xmm11, 144
	movaps %xmm12, 160(%rsp)
	.seh_savexmm %xmm12, 160
	movaps %xmm13, 176(%rsp)
	.seh_savexmm %xmm13, 176
	movaps %xmm14, 192(%rsp)
	.seh_savexmm %xmm14, 192
	movaps %xmm15, 208(%rsp)
	.seh_savexmm %xmm15, 208
	.seh_endprologue
#endif
	movl %eax, 48(%rsp)

	// The common path needs no call; only an unknown capability probes CPUID.
	movl Lcpu_caps(%rip), %eax
	cmpl $2, %eax
	je Lschedule
	testl %eax, %eax
	jnz Lunsupported
	call Lprobe_cpu
	testl %eax, %eax
	jz Lunsupported
Lschedule:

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
	movdqu 16(%rax), %xmm3
	movdqa %xmm0, 0(%rsp)
	expand_key %xmm4, %xmm0, %xmm3, 1, 255
	expand_key %xmm5, %xmm3, %xmm4
	expand_key %xmm6, %xmm4, %xmm5, 2, 255
	expand_key %xmm7, %xmm5, %xmm6
	expand_key %xmm8, %xmm6, %xmm7, 4, 255
	expand_key %xmm9, %xmm7, %xmm8
	expand_key %xmm10, %xmm8, %xmm9, 8, 255
	expand_key %xmm11, %xmm9, %xmm10
	expand_key %xmm12, %xmm10, %xmm11, 16, 255
	expand_key %xmm13, %xmm11, %xmm12
	expand_key %xmm14, %xmm12, %xmm13, 32, 255
	expand_key %xmm15, %xmm13, %xmm14
	expand_key %xmm0, %xmm14, %xmm15, 64, 255

	// Only K0, K14 and their XOR need stack slots. All thirteen middle
	// keys already occupy xmm3-xmm15; there are no schedule spill/reloads.
	movdqa %xmm0, 32(%rsp)
	pxor 0(%rsp), %xmm0
	movdqa %xmm0, 16(%rsp)
	cmpl $0, 48(%rsp)
	je Ldecrypt_setup

	movdqu (%rdx), %xmm0
	movdqu 16(%rdx), %xmm2
	pxor 32(%rsp), %xmm2
	.p2align 4
Lencrypt_loop:
	transform_block %xmm1, %xmm2, 0, 0
	subl $16, %ecx
	jz Lsuccess
	transform_block %xmm2, %xmm1, 16, 0
	addq $32, %r10
	addq $32, %r11
	subl $16, %ecx
	jnz Lencrypt_loop
	jmp Lsuccess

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
	transform_block %xmm1, %xmm2, 0, 1
	subl $16, %ecx
	jz Lsuccess
	transform_block %xmm2, %xmm1, 16, 1
	addq $32, %r10
	addq $32, %r11
	subl $16, %ecx
	jnz Ldecrypt_loop
Lsuccess:
	xorl %eax, %eax
	jmp Lreturn

Lunsupported:
	movl $-3, %eax
Lreturn:
#ifdef _WIN32
	movaps 64(%rsp), %xmm6
	movaps 80(%rsp), %xmm7
	movaps 96(%rsp), %xmm8
	movaps 112(%rsp), %xmm9
	movaps 128(%rsp), %xmm10
	movaps 144(%rsp), %xmm11
	movaps 160(%rsp), %xmm12
	movaps 176(%rsp), %xmm13
	movaps 192(%rsp), %xmm14
	movaps 208(%rsp), %xmm15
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
