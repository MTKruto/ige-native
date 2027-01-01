import { assert, assertEquals } from "@std/assert";
import { ige256Decrypt, ige256Encrypt, init } from "@roj/tgcrypto";

const signature = {
  parameters: ["buffer", "buffer", "u32", "buffer", "buffer"],
  result: "i32",
} as const;
const suffix = Deno.build.os === "windows"
  ? "mtkruto_ige.dll"
  : Deno.build.os === "darwin"
  ? "libmtkruto_ige.dylib"
  : "libmtkruto_ige.so";
const libraryUrl = new URL(`../native/test-build/${Deno.build.os}-${Deno.build.arch}/test_${suffix}`, import.meta.url);

function openTestLibrary<T extends Deno.ForeignLibraryInterface>(symbols: T) {
  const library = Deno.dlopen(libraryUrl, symbols);
  return {
    symbols: library.symbols,
    [Symbol.dispose]() {
      library.close();
    },
  };
}

let seed = 0x6D746B72;
function random(length: number): Uint8Array<ArrayBuffer> {
  return Uint8Array.from({ length }, () => {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    return seed & 255;
  });
}

function padded(length: number, offset: number) {
  const storage = new Uint8Array(length + 96).fill(0xA5);
  const bytes = storage.subarray(32 + offset, 32 + offset + length);
  return {
    bytes,
    check() {
      assertEquals(storage.subarray(0, 32 + offset), new Uint8Array(32 + offset).fill(0xA5));
      assertEquals(storage.subarray(32 + offset + length), new Uint8Array(64 - offset).fill(0xA5));
    },
  };
}

Deno.test("assembly ABI, raw arguments, randomized vectors, offsets and in-place transforms", async () => {
  await init();
  using library = openTestLibrary({
    mtkruto_ige_encrypt_checked: signature,
    mtkruto_ige_decrypt_checked: signature,
    mtkruto_ige_abi_version: { parameters: [], result: "u32" },
    mtkruto_ige256_supported: { parameters: [], result: "i32" },
  });
  const transforms = [library.symbols.mtkruto_ige_encrypt_checked, library.symbols.mtkruto_ige_decrypt_checked];
  const references = [ige256Encrypt, ige256Decrypt];
  const key = random(32);
  const iv = random(32);
  const input = random(48);
  const output = new Uint8Array(48);
  // Exercise the first-call CPU probe before explicitly querying support.
  assertEquals(transforms[0](input, output, 48, key, iv), 0);
  assertEquals(output, ige256Encrypt(input, key, iv));
  assertEquals(library.symbols.mtkruto_ige_abi_version(), 1);
  assertEquals(library.symbols.mtkruto_ige256_supported(), 1);

  for (const transform of transforms) {
    for (let mask = 0; mask < 16; ++mask) {
      for (const length of [0, 1, 15, 16, 17, 31, 32, 0xFFFF_FFFF]) {
        if (!mask && length && length % 16 === 0) continue;
        output.fill(0xA5);
        assertEquals(
          transform(
            mask & 1 ? null : input,
            mask & 2 ? null : output,
            length,
            mask & 4 ? null : key,
            mask & 8 ? null : iv,
          ),
          mask ? -1 : -2,
        );
        assertEquals(output, new Uint8Array(48).fill(0xA5));
      }
    }
  }

  const lengths = [16, 32, 48, 64, 80, 128, 256, 1024, 16384];
  for (let trial = 0; trial < 802; ++trial) {
    const offset = trial & 31;
    const length = trial < 288
      ? lengths[trial % lengths.length]
      : trial >= 800
      ? 1024 * 1024
      : ((seed >>> 0) % 1024 + 1) * 16;
    const data = padded(length, offset);
    const result = padded(length, (offset * 7 + 3) & 31);
    const key = padded(32, (offset * 11 + 5) & 31);
    const iv = padded(32, (offset * 13 + 7) & 31);
    data.bytes.set(random(length));
    key.bytes.set(random(32));
    iv.bytes.set(random(32));
    if (trial < 2) {
      data.bytes.fill(trial ? 255 : 0);
      key.bytes.fill(trial ? 255 : 0);
      iv.bytes.fill(trial ? 255 : 0);
    }
    const original = data.bytes.slice();
    const savedKey = key.bytes.slice();
    const savedIv = iv.bytes.slice();
    for (let operation = 0; operation < 2; ++operation) {
      const expected = references[operation](data.bytes, key.bytes, iv.bytes);
      for (const inPlace of [false, true]) {
        result.bytes.set(original);
        assertEquals(
          transforms[operation](inPlace ? result.bytes : data.bytes, result.bytes, length, key.bytes, iv.bytes),
          0,
        );
        assertEquals(result.bytes, expected, `trial ${trial}, operation ${operation}, in-place ${inPlace}`);
        assertEquals(data.bytes, original);
        assertEquals(key.bytes, savedKey);
        assertEquals(iv.bytes, savedIv);
        for (const buffer of [data, result, key, iv]) buffer.check();
      }
    }
  }
});

// Place buffers immediately beside inaccessible pages to catch assembly
// overreads, speculative software preloads past the end, and overstores.
Deno.test("assembly respects protected input, output, key and IV boundaries", async () => {
  await init();
  using library = openTestLibrary({
    mtkruto_ige_encrypt_checked: signature,
    mtkruto_ige_decrypt_checked: signature,
  });
  const transforms = [library.symbols.mtkruto_ige_encrypt_checked, library.symbols.mtkruto_ige_decrypt_checked];
  const references = [ige256Encrypt, ige256Decrypt];
  const windows = Deno.build.os === "windows";
  const system = windows
    ? Deno.dlopen("kernel32.dll", {
      VirtualAlloc: { parameters: ["pointer", "usize", "u32", "u32"], result: "pointer" },
      VirtualProtect: { parameters: ["pointer", "usize", "u32", "buffer"], result: "i32" },
      VirtualFree: { parameters: ["pointer", "usize", "u32"], result: "i32" },
    })
    : Deno.dlopen(Deno.build.os === "darwin" ? "/usr/lib/libSystem.B.dylib" : "libc.so.6", {
      getpagesize: { parameters: [], result: "i32" },
      mmap: { parameters: ["pointer", "usize", "i32", "i32", "i32", "i64"], result: "pointer" },
      mprotect: { parameters: ["pointer", "usize", "i32"], result: "i32" },
      munmap: { parameters: ["pointer", "usize"], result: "i32" },
    });
  const symbols = system.symbols;
  const page = "getpagesize" in symbols ? symbols.getpagesize() : 4096;
  function protect(pointer: Deno.PointerObject, readOnly: boolean) {
    if ("VirtualProtect" in symbols) {
      assertEquals(symbols.VirtualProtect(pointer, BigInt(page), readOnly ? 2 : 4, new Uint32Array(1)), 1);
    } else {
      assertEquals(symbols.mprotect(pointer, BigInt(page), readOnly ? 1 : 3), 0);
    }
  }
  function guarded(length: number, atEnd: boolean, readOnly: boolean) {
    const base = "VirtualAlloc" in symbols
      ? symbols.VirtualAlloc(null, BigInt(page * 3), 0x3000, 1)
      : symbols.mmap(null, BigInt(page * 3), 0, 2 | (Deno.build.os === "darwin" ? 0x1000 : 0x20), -1, 0n);
    if (!base || Deno.UnsafePointer.value(base) === 0xFFFF_FFFF_FFFF_FFFFn) throw new Error("Memory allocation failed");
    const middle = Deno.UnsafePointer.offset(base, page);
    assert(middle);
    protect(middle, false);
    const start = Deno.UnsafePointer.offset(middle, atEnd ? page - length : 0);
    assert(start);
    const bytes = new Uint8Array(new Deno.UnsafePointerView(start).getArrayBuffer(length));
    const actual = Deno.UnsafePointer.of(bytes);
    assert(actual);
    assertEquals(Deno.UnsafePointer.value(actual), Deno.UnsafePointer.value(start));
    bytes.set(random(length));
    if (readOnly) protect(middle, true);
    return {
      bytes,
      [Symbol.dispose]() {
        if ("VirtualFree" in symbols) assertEquals(symbols.VirtualFree(base, 0n, 0x8000), 1);
        else assertEquals(symbols.munmap(base, BigInt(page * 3)), 0);
      },
    };
  }
  try {
    for (const atEnd of [false, true]) {
      for (const length of [16, 32, 48, 64, 80, 96, 112, 128, 144, 256, 1024]) {
        using input = guarded(length, atEnd, true);
        using output = guarded(length, atEnd, false);
        using key = guarded(32, atEnd, true);
        using iv = guarded(32, atEnd, true);
        for (let operation = 0; operation < 2; ++operation) {
          const expected = references[operation](input.bytes, key.bytes, iv.bytes);
          for (const inPlace of [false, true]) {
            output.bytes.set(input.bytes);
            assertEquals(
              transforms[operation](inPlace ? output.bytes : input.bytes, output.bytes, length, key.bytes, iv.bytes),
              0,
            );
            assertEquals(output.bytes, expected);
          }
        }
      }
    }
  } finally {
    system.close();
  }
});
