# Native AES-256-IGE

The cryptographic core is assembly. `mtkruto_ige_napi.c` remains the Node-API adapter; `mtkruto_ige.h` defines its
public ABI.

| Targets                                    | Core                    | Instructions       |
| ------------------------------------------ | ----------------------- | ------------------ |
| macOS ARM64, Linux ARM64                   | `mtkruto_ige_aarch64.S` | ARMv8 AES and NEON |
| macOS x86-64, Linux x86-64, Windows x86-64 | `mtkruto_ige_x86_64.S`  | AES-NI and SSE2    |

The `.S` files use the assembler preprocessor for platform symbol names, CPU detection, and calling conventions. They
are maintained directly; builds do not generate assembly from a C implementation.

The ARM64 core expands keys with AESE and retains all round keys in caller-saved vector registers. It folds the IGE
boundary XORs into the next first-round key operand. The x86-64 core expands keys with AESKEYGENASSIST, retains all
thirteen middle round keys in registers, and folds the output XOR into AESENCLAST/AESDECLAST. Both retain all 14 AES-256
rounds, use no lookup tables, and support unaligned buffers and exact in-place transforms. Key and IV inputs remain
unchanged.

On x86-64, a cached CPUID check gates every transform. On Linux ARM64, a cached `getauxval(AT_HWCAP)` check gates AES
instructions. Apple Silicon provides AES. Calls return `-1` for null pointers, `-2` for zero/non-block-aligned lengths,
and `-3` for unsupported CPUs, in that order. The byte length is an unsigned 32-bit value. Arbitrary overlapping buffers
are not part of the API contract.

Windows preserves XMM6–XMM15 and supplies SEH unwind metadata. SysV and AAPCS64 nonvolatile registers are preserved. The
standalone Windows DLL needs no C runtime or entry point. The Node addon retains its normal Node-API/CRT build.

## Build and validate

Install Clang, Deno, Node, and the usual node-gyp platform prerequisites. Windows additionally needs Clang on PATH to
assemble the core; MSVC still compiles the Node-API adapter.

```sh
npm ci --prefix napi
deno task test
deno task test:napi
deno task check
deno task bench
```

`deno task test` builds a separate test library with `tests/abi_probe.S`, then compares both transforms against the
independent WASM reference. Tests cover 802 deterministic cases, varied keys and IVs, all alignment offsets, exact
in-place operation, invalid arguments, nonvolatile registers, and protected page boundaries.
`benchmarks/assembly_bench.ts` measures 16 B through 1 MiB with reusable buffers and key setup included; `ige_bench.ts`
also measures the public provider against WASM.

CI runs these checks and benchmarks on all five native targets, including Windows artifact reproducibility. Timing
results depend on the CPU; cross-assembly and Rosetta runs do not establish native Intel or AMD performance.
