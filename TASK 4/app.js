import { decryptFile, encryptFile } from "./file_crypto.mjs";

const encryptForm = document.querySelector("#encrypt-form");
const decryptForm = document.querySelector("#decrypt-form");

function setStatus(element, message, isError = false) {
  element.textContent = message;
  element.dataset.state = isError ? "error" : "success";
}

function setBusy(form, busy) {
  form.querySelector("button").disabled = busy;
}

function downloadFile(bytes, fileName, type) {
  const url = URL.createObjectURL(new Blob([bytes], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

encryptForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = encryptForm.elements.file.files[0];
  const passphrase = encryptForm.elements.passphrase.value;
  const status = document.querySelector("#encrypt-status");
  if (!file) {
    setStatus(status, "Choose a file to protect.", true);
    return;
  }
  if (file.size > 100 * 1024 * 1024) {
    setStatus(status, "Files must be 100 MB or smaller.", true);
    return;
  }

  setBusy(encryptForm, true);
  setStatus(status, "Protecting file on this device...");
  try {
    const protectedBytes = await encryptFile(
      new Uint8Array(await file.arrayBuffer()),
      file.name,
      passphrase
    );
    downloadFile(protectedBytes, "protected-file.safefile", "application/octet-stream");
    encryptForm.elements.passphrase.value = "";
    setStatus(status, "Protected file downloaded. Keep your passphrase safe; it cannot be recovered.");
  } catch (error) {
    setStatus(status, error.message || "Could not protect this file.", true);
  } finally {
    setBusy(encryptForm, false);
  }
});

decryptForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = decryptForm.elements.file.files[0];
  const passphrase = decryptForm.elements.passphrase.value;
  const status = document.querySelector("#decrypt-status");
  if (!file) {
    setStatus(status, "Choose a protected file to restore.", true);
    return;
  }
  if (file.size > 100 * 1024 * 1024 + 65535 + 64) {
    setStatus(status, "This protected file is larger than the supported limit.", true);
    return;
  }

  setBusy(decryptForm, true);
  setStatus(status, "Restoring file on this device...");
  try {
    const restored = await decryptFile(new Uint8Array(await file.arrayBuffer()), passphrase);
    downloadFile(restored.content, restored.fileName, "application/octet-stream");
    decryptForm.elements.passphrase.value = "";
    setStatus(status, `Restored file downloaded as "${restored.fileName}".`);
  } catch (error) {
    setStatus(status, error.message || "Could not restore this file.", true);
  } finally {
    setBusy(decryptForm, false);
  }
});
