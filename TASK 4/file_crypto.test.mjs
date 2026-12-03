import assert from "node:assert/strict";
import test from "node:test";

const { decryptFile, encryptFile } = await import("./file_crypto.mjs");

test("round-trips binary content and preserves a Unicode file name", async () => {
  const original = new Uint8Array([0, 1, 2, 255, 0, 128]);
  const protectedBytes = await encryptFile(original, "résumé.bin", "a long enough passphrase");
  const restored = await decryptFile(protectedBytes, "a long enough passphrase");

  assert.equal(restored.fileName, "résumé.bin");
  assert.deepEqual(restored.content, original);
  assert.notDeepEqual(protectedBytes, original);
});

test("round-trips empty files", async () => {
  const protectedBytes = await encryptFile(new Uint8Array(), "empty.txt", "a long enough passphrase");
  const restored = await decryptFile(protectedBytes, "a long enough passphrase");

  assert.equal(restored.fileName, "empty.txt");
  assert.equal(restored.content.length, 0);
});

test("rejects a wrong passphrase and modified ciphertext", async () => {
  const protectedBytes = await encryptFile(new Uint8Array([1, 2, 3]), "file.txt", "a long enough passphrase");
  await assert.rejects(
    decryptFile(protectedBytes, "a different passphrase"),
    /Incorrect passphrase or protected file is damaged/
  );

  protectedBytes[protectedBytes.length - 1] ^= 1;
  await assert.rejects(
    decryptFile(protectedBytes, "a long enough passphrase"),
    /Incorrect passphrase or protected file is damaged/
  );
});

test("rejects short encryption passphrases and invalid file formats", async () => {
  await assert.rejects(encryptFile(new Uint8Array(), "file.txt", "too short"), /at least 12/);
  await assert.rejects(decryptFile(new Uint8Array(40), "passphrase"), /not a valid protected file/);
});
