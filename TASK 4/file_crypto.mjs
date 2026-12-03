const MAGIC = new TextEncoder().encode("SAFEFILE");
const VERSION = 1;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const HEADER_LENGTH = MAGIC.length + 1 + SALT_LENGTH + IV_LENGTH;
const TAG_LENGTH = 16;
const MAX_FILE_SIZE = 100 * 1024 * 1024;
const MAX_PASSPHRASE_BYTES = 4096;
const ITERATIONS = 600_000;

function validatePassphrase(passphrase, minimumLength) {
  if (typeof passphrase !== "string" || Array.from(passphrase).length < minimumLength) {
    throw new Error(
      minimumLength === 12
        ? "Use a passphrase with at least 12 characters."
        : "Enter the passphrase used to protect this file."
    );
  }
  if (new TextEncoder().encode(passphrase).length > MAX_PASSPHRASE_BYTES) {
    throw new Error("Passphrase must be 4096 bytes or fewer.");
  }
}

function createHeader(salt, iv) {
  const header = new Uint8Array(HEADER_LENGTH);
  header.set(MAGIC);
  header[MAGIC.length] = VERSION;
  header.set(salt, MAGIC.length + 1);
  header.set(iv, MAGIC.length + 1 + SALT_LENGTH);
  return header;
}

async function deriveKey(passphrase, salt) {
  const material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: ITERATIONS },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function safeFileName(fileName) {
  const name = String(fileName).split(/[\\/]/).pop() || "restored-file";
  const encoded = new TextEncoder().encode(name);
  if (encoded.length > 65535) {
    throw new Error("File name is too long to store in the protected file.");
  }
  return encoded;
}

export async function encryptFile(fileBytes, fileName, passphrase) {
  validatePassphrase(passphrase, 12);
  const content = fileBytes instanceof Uint8Array ? fileBytes : new Uint8Array(fileBytes);
  if (content.length > MAX_FILE_SIZE) {
    throw new Error("Files must be 100 MB or smaller.");
  }

  const encodedName = safeFileName(fileName);
  const payload = new Uint8Array(2 + encodedName.length + content.length);
  new DataView(payload.buffer).setUint16(0, encodedName.length);
  payload.set(encodedName, 2);
  payload.set(content, 2 + encodedName.length);

  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
  const header = createHeader(salt, iv);
  const key = await deriveKey(passphrase, salt);
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: header, tagLength: TAG_LENGTH * 8 },
    key,
    payload
  );

  const result = new Uint8Array(header.length + encrypted.byteLength);
  result.set(header);
  result.set(new Uint8Array(encrypted), header.length);
  return result;
}

export async function decryptFile(protectedBytes, passphrase) {
  validatePassphrase(passphrase, 1);
  const bytes = protectedBytes instanceof Uint8Array
    ? protectedBytes
    : new Uint8Array(protectedBytes);
  const minimumLength = HEADER_LENGTH + TAG_LENGTH + 2;
  if (bytes.length < minimumLength || bytes.length > MAX_FILE_SIZE + 65535 + minimumLength) {
    throw new Error("This is not a valid protected file.");
  }
  if (!MAGIC.every((byte, index) => bytes[index] === byte)) {
    throw new Error("This is not a valid protected file.");
  }
  if (bytes[MAGIC.length] !== VERSION) {
    throw new Error("This protected file uses an unsupported format version.");
  }

  const header = bytes.slice(0, HEADER_LENGTH);
  const saltStart = MAGIC.length + 1;
  const salt = bytes.slice(saltStart, saltStart + SALT_LENGTH);
  const iv = bytes.slice(saltStart + SALT_LENGTH, HEADER_LENGTH);
  const key = await deriveKey(passphrase, salt);
  let payload;
  try {
    payload = new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: header, tagLength: TAG_LENGTH * 8 },
      key,
      bytes.slice(HEADER_LENGTH)
    ));
  } catch (error) {
    if (error instanceof DOMException && error.name === "OperationError") {
      throw new Error("Incorrect passphrase or protected file is damaged.");
    }
    throw error;
  }

  if (payload.length < 2) {
    throw new Error("The protected file is damaged.");
  }
  const nameLength = new DataView(payload.buffer, payload.byteOffset, payload.byteLength)
    .getUint16(0);
  if (nameLength === 0 || nameLength > payload.length - 2) {
    throw new Error("The protected file is damaged.");
  }

  let fileName;
  try {
    fileName = new TextDecoder("utf-8", { fatal: true }).decode(payload.slice(2, 2 + nameLength));
  } catch (error) {
    if (error instanceof TypeError) {
      throw new Error("The protected file contains an invalid file name.");
    }
    throw error;
  }
  return { fileName, content: payload.slice(2 + nameLength) };
}
