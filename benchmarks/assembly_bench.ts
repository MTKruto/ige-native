import { openNativeIge } from "../mod.ts";

const provider = openNativeIge();
const library = Deno.dlopen(provider.libraryPath, {
  mtkruto_ige256_encrypt: { parameters: ["buffer", "buffer", "u32", "buffer", "buffer"], result: "i32" },
  mtkruto_ige256_decrypt: { parameters: ["buffer", "buffer", "u32", "buffer", "buffer"], result: "i32" },
});
provider.close();
const key = Uint8Array.from({ length: 32 }, (_, i) => i * 7 + 3);
const iv = Uint8Array.from({ length: 32 }, (_, i) => i * 11 + 5);

// Reuse buffers to measure the assembly call, including key expansion,
// without charging a fresh JS output allocation on every iteration.
for (const size of [16, 64, 1024, 16384, 1024 * 1024]) {
  const data = Uint8Array.from({ length: size }, (_, i) => (i * 31 + (i >>> 8) * 17) & 255);
  const output = new Uint8Array(size);
  for (
    const [operation, transform] of [
      ["encrypt", library.symbols.mtkruto_ige256_encrypt],
      ["decrypt", library.symbols.mtkruto_ige256_decrypt],
    ] as const
  ) {
    Deno.bench(`assembly ${operation} ${size} bytes (including key setup)`, () => {
      if (transform(data, output, size, key, iv) !== 0) throw new Error("Native transform failed");
    });
  }
}
