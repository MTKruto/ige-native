// AES-256-IGE for AArch64 (Darwin and Linux). Uses only ARMv8 AES/NEON instructions.
// x0 = input, x1 = output, w2 = byte length, x3 = key, x4 = IV.
// Round keys stay in v0-v7/v16-v22; v8-v15 and callee-saved GPRs are untouched.
// The hot paths need neither a stack frame nor key spills. Linux probes AES once.

#include "platform.inc"

#ifdef __APPLE__
	.build_version macos, 11, 0
#endif
	.text

// Expand one 128-bit half of the AES-256 key schedule. Replicating the last
// word makes ShiftRows a no-op, so AESE with zero supplies SubWord. Even
// halves also apply RotWord and Rcon. Two shifts form the four-word XOR prefix.
	.macro expand_key dst, older, newer, rcon=0
	dup v29.4s, \newer\().s[3]
	.if \rcon
	ext v29.16b, v29.16b, v29.16b, #1
	.endif
	aese v29.16b, v31.16b
	.if \rcon
	movi v30.4s, #\rcon
	eor v29.16b, v29.16b, v30.16b
	.endif
	ext v30.16b, v31.16b, \older\().16b, #12
	eor \dst\().16b, \older\().16b, v30.16b
	ext v30.16b, v31.16b, \dst\().16b, #8
	eor \dst\().16b, \dst\().16b, v30.16b
	eor \dst\().16b, \dst\().16b, v29.16b
	.endm

// Three unrolled blocks rotate input/history registers without copies.
// Check the remaining length after each block before loading another input.
	.macro transform_block input, previous, older, lastkey, decrypt=0
	ldr q\input, [x0], #16
	eor v26.16b, v\input\().16b, v\older\().16b
	eor v26.16b, v26.16b, v28.16b
	subs w2, w2, #16
	.if \decrypt
	aesd v23.16b, v26.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v21.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v20.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v19.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v18.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v17.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v16.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v7.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v6.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v5.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v4.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v3.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v2.16b
	aesimc v23.16b, v23.16b
	aesd v23.16b, v1.16b
	.else
	aese v23.16b, v26.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v1.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v2.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v3.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v4.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v5.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v6.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v7.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v16.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v17.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v18.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v19.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v20.16b
	aesmc v23.16b, v23.16b
	aese v23.16b, v21.16b
	.endif
	eor v27.16b, v\previous\().16b, v\lastkey\().16b
	eor v27.16b, v27.16b, v23.16b
	str q27, [x1], #16
	.endm

	.globl SYM(mtkruto_ige_abi_version)
#ifdef __ELF__
	.type SYM(mtkruto_ige_abi_version), @function
#endif
	.p2align 2
SYM(mtkruto_ige_abi_version):
	.cfi_startproc
	mov w0, #1
	ret
	.cfi_endproc

	.globl SYM(mtkruto_ige256_supported)
#ifdef __ELF__
	.type SYM(mtkruto_ige256_supported), @function
#endif
	.p2align 2
SYM(mtkruto_ige256_supported):
	.cfi_startproc
#ifdef __linux__
	adrp x8, Lcpu_caps
	ldr w0, [x8, :lo12:Lcpu_caps]
	cbnz w0, Lsupported_cached
	stp x29, x30, [sp, #-16]!
	.cfi_def_cfa_offset 16
	.cfi_offset x29, -16
	.cfi_offset x30, -8
	mov x29, sp
	mov w0, #16                 // AT_HWCAP
	bl getauxval
	ubfx w0, w0, #3, #1         // HWCAP_AES
	add w0, w0, #1              // 0 = unknown, 1 = absent, 2 = present
	adrp x8, Lcpu_caps
	str w0, [x8, :lo12:Lcpu_caps]
	ldp x29, x30, [sp], #16
	.cfi_def_cfa_offset 0
	.cfi_restore x29
	.cfi_restore x30
Lsupported_cached:
	sub w0, w0, #1
#else
	mov w0, #1
#endif
	ret
	.cfi_endproc

	.globl SYM(mtkruto_ige256_encrypt)
#ifdef __ELF__
	.type SYM(mtkruto_ige256_encrypt), @function
#endif
	.p2align 2
SYM(mtkruto_ige256_encrypt):
	.cfi_startproc
	mov w5, #1
	b Ltransform_ige
	.cfi_endproc

	.globl SYM(mtkruto_ige256_decrypt)
#ifdef __ELF__
	.type SYM(mtkruto_ige256_decrypt), @function
#endif
	.p2align 2
SYM(mtkruto_ige256_decrypt):
	.cfi_startproc
	mov w5, #0
	b Ltransform_ige
	.cfi_endproc

	.p2align 4
Ltransform_ige:
	.cfi_startproc
	cbz x0, Linvalid_argument
	cbz x1, Linvalid_argument
	cbz x3, Linvalid_argument
	cbz x4, Linvalid_argument
	cbz w2, Linvalid_length
	tst w2, #15
	b.ne Linvalid_length

#ifdef __linux__
	adrp x6, Lcpu_caps
	ldr w7, [x6, :lo12:Lcpu_caps]
	cmp w7, #2
	b.eq Lschedule
	cbnz w7, Lunsupported
	stp x29, x30, [sp, #-64]!
	.cfi_def_cfa_offset 64
	.cfi_offset x29, -64
	.cfi_offset x30, -56
	mov x29, sp
	stp x0, x1, [sp, #16]
	stp x2, x3, [sp, #32]
	stp x4, x5, [sp, #48]
	bl SYM(mtkruto_ige256_supported)
	mov w6, w0
	ldp x0, x1, [sp, #16]
	ldp x2, x3, [sp, #32]
	ldp x4, x5, [sp, #48]
	ldp x29, x30, [sp], #64
	.cfi_def_cfa_offset 0
	.cfi_restore x29
	.cfi_restore x30
	cbz w6, Lunsupported
Lschedule:
#endif
	ldp q0, q1, [x3]
	movi v31.16b, #0
	expand_key v2, v0, v1, 1
	expand_key v3, v1, v2
	expand_key v4, v2, v3, 2
	expand_key v5, v3, v4
	expand_key v6, v4, v5, 4
	expand_key v7, v5, v6
	expand_key v16, v6, v7, 8
	expand_key v17, v7, v16
	expand_key v18, v16, v17, 16
	expand_key v19, v17, v18
	expand_key v20, v18, v19, 32
	expand_key v21, v19, v20
	expand_key v22, v20, v21, 64
	eor v28.16b, v0.16b, v22.16b
	movi v29.16b, #0
	cbz w5, Ldecrypt_setup

	ldp q23, q24, [x4]
	eor v23.16b, v23.16b, v22.16b

// Keep the last AESE result in v23, before the final key/IGE XOR. Fold that
// XOR and the next input into the next AESE's key operand, removing both
// boundary XORs from the serial AES dependency chain. v24 is input[i-1],
// v29 is input[i-2], with IV[16:32] and zero as their initial values.
// Load each input before its output store to support exact in-place operation.
	.p2align 4
Lencrypt_loop:
	transform_block 25, 24, 29, 22, 0
	b.ne Lencrypt_second
	mov w0, #0
	ret
Lencrypt_second:
	transform_block 29, 25, 24, 22, 0
	b.ne Lencrypt_third
	mov w0, #0
	ret
Lencrypt_third:
	transform_block 24, 29, 25, 22, 0
	b.ne Lencrypt_loop
	mov w0, #0
	ret

Ldecrypt_setup:
	aesimc v1.16b, v1.16b
	aesimc v2.16b, v2.16b
	aesimc v3.16b, v3.16b
	aesimc v4.16b, v4.16b
	aesimc v5.16b, v5.16b
	aesimc v6.16b, v6.16b
	aesimc v7.16b, v7.16b
	aesimc v16.16b, v16.16b
	aesimc v17.16b, v17.16b
	aesimc v18.16b, v18.16b
	aesimc v19.16b, v19.16b
	aesimc v20.16b, v20.16b
	aesimc v21.16b, v21.16b
	ldp q24, q23, [x4]
	eor v23.16b, v23.16b, v0.16b

// Decryption uses the same boundary-XOR folding, with the IV halves and
// round keys reversed. Only the thirteen middle keys need InvMixColumns.
	.p2align 4
Ldecrypt_loop:
	transform_block 25, 24, 29, 0, 1
	b.ne Ldecrypt_second
	mov w0, #0
	ret
Ldecrypt_second:
	transform_block 29, 25, 24, 0, 1
	b.ne Ldecrypt_third
	mov w0, #0
	ret
Ldecrypt_third:
	transform_block 24, 29, 25, 0, 1
	b.ne Ldecrypt_loop
	mov w0, #0
	ret

Linvalid_argument:
	mov w0, #-1
	ret
Linvalid_length:
	mov w0, #-2
	ret
#ifdef __linux__
Lunsupported:
	mov w0, #-3
	ret
#endif
	.cfi_endproc

#ifdef __APPLE__
.subsections_via_symbols
#else
	.bss
	.p2align 2
Lcpu_caps:
	.zero 4
	.section .note.GNU-stack,"",@progbits
#endif
