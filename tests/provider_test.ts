import { assert, assertEquals, assertRejects, assertThrows } from "@std/assert";
import {
  ige256Decrypt as referenceDecrypt,
  ige256Encrypt as referenceEncrypt,
  init as initReference,
} from "@roj/tgcrypto";
import { openNativeIge } from "../mod.ts";

function bytes(length: number, seed: number): Uint8Array<ArrayBuffer> {
  const storage = new Uint8Array(length + 9);
  const view = storage.subarray(5, 5 + length) as Uint8Array<ArrayBuffer>;
  for (let i = 0; i < view.byteLength; ++i) {
    view[i] = (seed + i * 29 + (i >>> 8) * 17) & 0xFF;
  }
  return view;
}

function decodeHex(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(value.match(/../g) ?? [], (byte) => Number.parseInt(byte, 16));
}

Deno.test("native AES-256-IGE matches the reference implementation", async (t) => {
  await initReference();
  const provider = openNativeIge();

  try {
    assertEquals(provider.target, `${Deno.build.os}-${Deno.build.arch}`);
    assert(provider.libraryPath instanceof URL);
    assertEquals(
      provider.libraryPath.pathname.split("/").at(-1),
      Deno.build.os === "windows"
        ? "mtkruto_ige.dll"
        : Deno.build.os === "darwin"
        ? "libmtkruto_ige.dylib"
        : "libmtkruto_ige.so",
    );

    await t.step("fixed vector", async () => {
      const plaintext = Uint8Array.from({ length: 32 }, (_, i) => i);
      const key = Uint8Array.from({ length: 32 }, (_, i) => i);
      const iv = Uint8Array.from({ length: 32 }, (_, i) => i + 32);
      const ciphertext = decodeHex("42e66e1a756cccf5b27acc47523ad074ee39bf54e3db37bbdf415df6b400fca9");
      assertEquals(provider.ige256Encrypt(plaintext, key, iv), ciphertext);
      assertEquals(provider.ige256Decrypt(ciphertext, key, iv), plaintext);
      assertEquals(await provider.ige256EncryptAsync(plaintext, key, iv), ciphertext);
      assertEquals(await provider.ige256DecryptAsync(ciphertext, key, iv), plaintext);
    });

    for (const length of [16, 32, 64, 1024, 1024 * 1024]) {
      await t.step(`${length} bytes`, () => {
        const data = bytes(length, length & 0xFF);
        const key = bytes(32, 0x33);
        const iv = bytes(32, 0x77);
        const originalData = data.slice();
        const originalKey = key.slice();
        const originalIv = iv.slice();

        const expectedEncrypted = referenceEncrypt(data, key, iv);
        const encrypted = provider.ige256Encrypt(data, key, iv);
        assertEquals(encrypted, expectedEncrypted);
        assert(encrypted.buffer !== data.buffer);
        assertEquals(provider.ige256Decrypt(encrypted, key, iv), data);
        assertEquals(referenceDecrypt(encrypted, key, iv), data);
        assertEquals(data, originalData);
        assertEquals(key, originalKey);
        assertEquals(iv, originalIv);
      });
    }

    await t.step("invalid inputs", () => {
      const key = new Uint8Array(32);
      const iv = new Uint8Array(32);
      assertThrows(() => provider.ige256Encrypt(new Uint8Array(), key, iv), RangeError);
      assertThrows(() => provider.ige256Encrypt(new Uint8Array(15), key, iv), RangeError);
      assertThrows(() => provider.ige256Encrypt(new Uint8Array(16), new Uint8Array(31), iv), RangeError);
      assertThrows(() => provider.ige256Decrypt(new Uint8Array(16), key, new Uint8Array(31)), RangeError);
    });
  } finally {
    provider.close();
  }

  assert(provider.closed);
  assertThrows(() => provider.ige256Encrypt(new Uint8Array(16), new Uint8Array(32), new Uint8Array(32)));
});

Deno.test("mixed async encryption and decryption drain queued calls safely on close", async (t) => {
  await initReference();
  const cases = Array.from({ length: 12 }, (_, i) => {
    const data = bytes(i % 2 ? 1024 * 1024 : 16 * (i + 1), i);
    const key = bytes(32, i * 7);
    const iv = bytes(32, i * 11);
    const ciphertext = referenceEncrypt(data, key, iv);
    return { data, key, iv, ciphertext };
  }).flatMap((value) => [{ ...value, encrypt: true }, { ...value, encrypt: false }]);
  for (const maxConcurrency of [1, 2, 4]) {
    await t.step(`concurrency ${maxConcurrency}`, async () => {
      const provider = openNativeIge({ maxConcurrency });
      const order: number[] = [];
      const promises = cases.map(async ({ data, key, iv, ciphertext, encrypt }, i) => {
        const keyBefore = key.slice();
        const ivBefore = iv.slice();
        const input = encrypt ? data : ciphertext;
        const inputBefore = input.slice();
        const result = await (encrypt ? provider.ige256EncryptAsync : provider.ige256DecryptAsync)(input, key, iv);
        order.push(i);
        assertEquals(result, encrypt ? ciphertext : data);
        assert(result.buffer !== input.buffer);
        assertEquals(key, keyBefore);
        assertEquals(iv, ivBefore);
        assertEquals(input, inputBefore);
      });
      // Both running and queued calls have been accepted, but cannot have completed yet.
      provider.close();
      provider.close();
      assert(provider.closed);
      await assertRejects(() => provider.ige256DecryptAsync(cases[0].ciphertext, cases[0].key, cases[0].iv));
      await assertRejects(() => provider.ige256EncryptAsync(cases[0].data, cases[0].key, cases[0].iv));
      assertThrows(() => provider.ige256Decrypt(cases[0].ciphertext, cases[0].key, cases[0].iv));
      await Promise.all([...promises, provider.closeAsync()]);
      if (maxConcurrency === 1) {
        assertEquals(order, cases.map((_, i) => i));
      }
      await provider[Symbol.asyncDispose]();
    });
  }
});

Deno.test("async transforms validate arguments without consuming a queue slot", async () => {
  for (const maxConcurrency of [0, -1, 1.5, NaN, Infinity]) {
    assertThrows(() => openNativeIge({ maxConcurrency }), RangeError);
  }
  await using provider = openNativeIge({ maxConcurrency: 1 });
  const key = bytes(32, 1);
  const iv = bytes(32, 2);
  for (const transform of [provider.ige256EncryptAsync, provider.ige256DecryptAsync]) {
    await assertRejects(() => transform(new Uint8Array(), key, iv), RangeError);
    await assertRejects(() => transform(new Uint8Array(15), key, iv), RangeError);
    await assertRejects(() => transform(new Uint8Array(16), key.subarray(1), iv), RangeError);
    await assertRejects(() => transform(new Uint8Array(16), key, iv.subarray(1)), RangeError);
  }
  const data = bytes(1024, 3);
  const ciphertext = provider.ige256Encrypt(data, key, iv);
  assertEquals(await provider.ige256EncryptAsync(data, key, iv), ciphertext);
  assertEquals(await provider.ige256DecryptAsync(ciphertext, key, iv), data);
  assertEquals(provider.ige256Decrypt(ciphertext, key, iv), data);
});
