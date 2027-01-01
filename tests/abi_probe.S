// Test-only ABI probes. Return -99 if a nonvolatile register was changed.
#include "../native/platform.inc"
	.text
	.macro probe name, target
	.globl \name
	.p2align 4
#if defined(__aarch64__)
\name:
	.cfi_startproc
	sub sp, sp, #176
	.cfi_def_cfa_offset 176
	stp x19, x20, [sp, #0]
	.cfi_offset x19, -176
	.cfi_offset x20, -168
	stp x21, x22, [sp, #16]
	.cfi_offset x21, -160
	.cfi_offset x22, -152
	stp x23, x24, [sp, #32]
	.cfi_offset x23, -144
	.cfi_offset x24, -136
	stp x25, x26, [sp, #48]
	.cfi_offset x25, -128
	.cfi_offset x26, -120
	stp x27, x28, [sp, #64]
	.cfi_offset x27, -112
	.cfi_offset x28, -104
	stp x29, x30, [sp, #80]
	.cfi_offset x29, -96
	.cfi_offset x30, -88
	stp d8, d9, [sp, #96]
	stp d10, d11, [sp, #112]
	stp d12, d13, [sp, #128]
	stp d14, d15, [sp, #144]
	mov x19, #19
	mov x20, #20
	mov x21, #21
	mov x22, #22
	mov x23, #23
	mov x24, #24
	mov x25, #25
	mov x26, #26
	mov x27, #27
	mov x28, #28
	mov x29, #29
	mov x6, #8
	fmov d8, x6
	mov x6, #9
	fmov d9, x6
	mov x6, #10
	fmov d10, x6
	mov x6, #11
	fmov d11, x6
	mov x6, #12
	fmov d12, x6
	mov x6, #13
	fmov d13, x6
	mov x6, #14
	fmov d14, x6
	mov x6, #15
	fmov d15, x6
	bl \target
	str w0, [sp, #160]
	cmp x19, #19
	b.ne 1f
	cmp x20, #20
	b.ne 1f
	cmp x21, #21
	b.ne 1f
	cmp x22, #22
	b.ne 1f
	cmp x23, #23
	b.ne 1f
	cmp x24, #24
	b.ne 1f
	cmp x25, #25
	b.ne 1f
	cmp x26, #26
	b.ne 1f
	cmp x27, #27
	b.ne 1f
	cmp x28, #28
	b.ne 1f
	cmp x29, #29
	b.ne 1f
	fmov x6, d8
	cmp x6, #8
	b.ne 1f
	fmov x6, d9
	cmp x6, #9
	b.ne 1f
	fmov x6, d10
	cmp x6, #10
	b.ne 1f
	fmov x6, d11
	cmp x6, #11
	b.ne 1f
	fmov x6, d12
	cmp x6, #12
	b.ne 1f
	fmov x6, d13
	cmp x6, #13
	b.ne 1f
	fmov x6, d14
	cmp x6, #14
	b.ne 1f
	fmov x6, d15
	cmp x6, #15
	b.ne 1f
	ldr w0, [sp, #160]
	b 2f
1:
	mov w0, #-99
2:
	ldp x19, x20, [sp, #0]
	ldp x21, x22, [sp, #16]
	ldp x23, x24, [sp, #32]
	ldp x25, x26, [sp, #48]
	ldp x27, x28, [sp, #64]
	ldp x29, x30, [sp, #80]
	ldp d8, d9, [sp, #96]
	ldp d10, d11, [sp, #112]
	ldp d12, d13, [sp, #128]
	ldp d14, d15, [sp, #144]
	add sp, sp, #176
	.cfi_def_cfa_offset 0
	ret
	.cfi_endproc
#else
#ifdef _WIN32
	.seh_proc \name
#endif
\name:
	.cfi_startproc
	pushq %rbx
	.cfi_adjust_cfa_offset 8
	.cfi_offset %rbx, -16
#ifdef _WIN32
	.seh_pushreg %rbx
#endif
	pushq %rbp
	.cfi_adjust_cfa_offset 8
	.cfi_offset %rbp, -24
#ifdef _WIN32
	.seh_pushreg %rbp
#endif
	pushq %r12
	.cfi_adjust_cfa_offset 8
	.cfi_offset %r12, -32
#ifdef _WIN32
	.seh_pushreg %r12
#endif
	pushq %r13
	.cfi_adjust_cfa_offset 8
	.cfi_offset %r13, -40
#ifdef _WIN32
	.seh_pushreg %r13
#endif
	pushq %r14
	.cfi_adjust_cfa_offset 8
	.cfi_offset %r14, -48
#ifdef _WIN32
	.seh_pushreg %r14
#endif
	pushq %r15
	.cfi_adjust_cfa_offset 8
	.cfi_offset %r15, -56
#ifdef _WIN32
	.seh_pushreg %r15
#endif
#ifdef _WIN32
	pushq %rdi
	.seh_pushreg %rdi
	pushq %rsi
	.seh_pushreg %rsi
	subq $216, %rsp
	.seh_stackalloc 216
	movaps %xmm6, 48(%rsp)
	.seh_savexmm %xmm6, 48
	movaps %xmm7, 64(%rsp)
	.seh_savexmm %xmm7, 64
	movaps %xmm8, 80(%rsp)
	.seh_savexmm %xmm8, 80
	movaps %xmm9, 96(%rsp)
	.seh_savexmm %xmm9, 96
	movaps %xmm10, 112(%rsp)
	.seh_savexmm %xmm10, 112
	movaps %xmm11, 128(%rsp)
	.seh_savexmm %xmm11, 128
	movaps %xmm12, 144(%rsp)
	.seh_savexmm %xmm12, 144
	movaps %xmm13, 160(%rsp)
	.seh_savexmm %xmm13, 160
	movaps %xmm14, 176(%rsp)
	.seh_savexmm %xmm14, 176
	movaps %xmm15, 192(%rsp)
	.seh_savexmm %xmm15, 192
	.seh_endprologue
	.cfi_def_cfa_offset 288
	movq 320(%rsp), %rax
	movq %rax, 32(%rsp)
	movq $17, %rdi
	movq $18, %rsi
	pcmpeqd %xmm6, %xmm6
	pcmpeqd %xmm7, %xmm7
	pcmpeqd %xmm8, %xmm8
	pcmpeqd %xmm9, %xmm9
	pcmpeqd %xmm10, %xmm10
	pcmpeqd %xmm11, %xmm11
	pcmpeqd %xmm12, %xmm12
	pcmpeqd %xmm13, %xmm13
	pcmpeqd %xmm14, %xmm14
	pcmpeqd %xmm15, %xmm15
#else
	subq $8, %rsp
	.cfi_adjust_cfa_offset 8
#endif
	movq $11, %rbx
	movq $12, %rbp
	movq $13, %r12
	movq $14, %r13
	movq $15, %r14
	movq $16, %r15
	call \target
#ifdef _WIN32
	movl %eax, 40(%rsp)
#else
	movl %eax, (%rsp)
#endif
	cmpq $11, %rbx
	jne 1f
	cmpq $12, %rbp
	jne 1f
	cmpq $13, %r12
	jne 1f
	cmpq $14, %r13
	jne 1f
	cmpq $15, %r14
	jne 1f
	cmpq $16, %r15
	jne 1f
#ifdef _WIN32
	cmpq $17, %rdi
	jne 1f
	cmpq $18, %rsi
	jne 1f
	pcmpeqd %xmm0, %xmm0
	movdqa %xmm6, %xmm1
	pcmpeqb %xmm0, %xmm1
	pmovmskb %xmm1, %eax
	cmpl $65535, %eax
	jne 1f
	movdqa %xmm7, %xmm1
	pcmpeqb %xmm0, %xmm1
	pmovmskb %xmm1, %eax
	cmpl $65535, %eax
	jne 1f
	movdqa %xmm8, %xmm1
	pcmpeqb %xmm0, %xmm1
	pmovmskb %xmm1, %eax
	cmpl $65535, %eax
	jne 1f
	movdqa %xmm9, %xmm1
	pcmpeqb %xmm0, %xmm1
	pmovmskb %xmm1, %eax
	cmpl $65535, %eax
	jne 1f
	movdqa %xmm10, %xmm1
	pcmpeqb %xmm0, %xmm1
	pmovmskb %xmm1, %eax
	cmpl $65535, %eax
	jne 1f
	movdqa %xmm11, %xmm1
	pcmpeqb %xmm0, %xmm1
	pmovmskb %xmm1, %eax
	cmpl $65535, %eax
	jne 1f
	movdqa %xmm12, %xmm1
	pcmpeqb %xmm0, %xmm1
	pmovmskb %xmm1, %eax
	cmpl $65535, %eax
	jne 1f
	movdqa %xmm13, %xmm1
	pcmpeqb %xmm0, %xmm1
	pmovmskb %xmm1, %eax
	cmpl $65535, %eax
	jne 1f
	movdqa %xmm14, %xmm1
	pcmpeqb %xmm0, %xmm1
	pmovmskb %xmm1, %eax
	cmpl $65535, %eax
	jne 1f
	movdqa %xmm15, %xmm1
	pcmpeqb %xmm0, %xmm1
	pmovmskb %xmm1, %eax
	cmpl $65535, %eax
	jne 1f
	movl 40(%rsp), %eax
#else
	movl (%rsp), %eax
#endif
	jmp 2f
1:
	movl $-99, %eax
2:
#ifdef _WIN32
	movaps 48(%rsp), %xmm6
	movaps 64(%rsp), %xmm7
	movaps 80(%rsp), %xmm8
	movaps 96(%rsp), %xmm9
	movaps 112(%rsp), %xmm10
	movaps 128(%rsp), %xmm11
	movaps 144(%rsp), %xmm12
	movaps 160(%rsp), %xmm13
	movaps 176(%rsp), %xmm14
	movaps 192(%rsp), %xmm15
	addq $216, %rsp
	popq %rsi
	popq %rdi
#else
	addq $8, %rsp
#endif
	.cfi_def_cfa_offset 56
	popq %r15
	.cfi_adjust_cfa_offset -8
	.cfi_restore %r15
	popq %r14
	.cfi_adjust_cfa_offset -8
	.cfi_restore %r14
	popq %r13
	.cfi_adjust_cfa_offset -8
	.cfi_restore %r13
	popq %r12
	.cfi_adjust_cfa_offset -8
	.cfi_restore %r12
	popq %rbp
	.cfi_adjust_cfa_offset -8
	.cfi_restore %rbp
	popq %rbx
	.cfi_adjust_cfa_offset -8
	.cfi_restore %rbx
	ret
	.cfi_endproc
#ifdef _WIN32
	.seh_endproc
#endif
#endif
	.endm
	probe SYM(mtkruto_ige_encrypt_checked), SYM(mtkruto_ige256_encrypt)
	probe SYM(mtkruto_ige_decrypt_checked), SYM(mtkruto_ige256_decrypt)
#ifdef _WIN32
	.section .drectve,"yn"
	.ascii " /EXPORT:mtkruto_ige_encrypt_checked /EXPORT:mtkruto_ige_decrypt_checked"
#elif !defined(__APPLE__)
	.section .note.GNU-stack,"",@progbits
#endif
