// The wallet's secrets (private key, vault phrase) encrypted with the user's password: PBKDF2-SHA256 (600,000 rounds)
// then AES-256-GCM, in this browser's localStorage. Nothing is sent anywhere.
const KEY = "flyai-wallet:keystore";
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function derive(password, salt) {
  const base = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 600_000, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
export async function seal(secrets, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await derive(password, salt), enc.encode(JSON.stringify(secrets)));
  localStorage.setItem(KEY, JSON.stringify({ v: 1, address: secrets.address, salt: b64(salt), iv: b64(iv), data: b64(data) }));
}
export async function unseal(password) {
  const box = saved();
  if (!box) throw new Error("no wallet saved in this browser");
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(box.iv) }, await derive(password, unb64(box.salt)), unb64(box.data));
    return JSON.parse(dec.decode(plain));
  } catch { throw new Error("wrong password"); }
}
export const saved = () => { try { return JSON.parse(localStorage.getItem(KEY) || "null"); } catch { return null; } };
export const forget = () => localStorage.removeItem(KEY);
