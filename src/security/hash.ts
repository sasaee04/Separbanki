function bufferToHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * محاسبه هش واقعی SHA-256 با استفاده از Web Crypto API (crypto.subtle.digest).
 */
export async function sha256FromBytes(data: ArrayBuffer | Uint8Array): Promise<string> {
  if (!globalThis.crypto?.subtle) {
    throw new Error('Web Crypto API (crypto.subtle) در این محیط در دسترس نیست.');
  }
  const view = data instanceof Uint8Array ? data : new Uint8Array(data);
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer);
  return bufferToHex(digest);
}

/**
 * محاسبه هش واقعی SHA-256 از بایت‌های فایل APK یا هر فایل بارگذاری‌شده روی مرورگر.
 */
export async function sha256FromFile(file: Blob): Promise<string> {
  const arrayBuffer = await file.arrayBuffer();
  return sha256FromBytes(arrayBuffer);
}

/**
 * محاسبه هش واقعی SHA-256 برای متن UTF-8 (مانند دامنه یا خلاصه فایل).
 */
export async function sha256FromText(text: string): Promise<string> {
  const encoded = new TextEncoder().encode(text);
  return sha256FromBytes(encoded);
}

/**
 * شناسه محلی کوتاه و غیررمزنگاری (برای ردیابی هم‌زمان در موتور محلی، بدون پیشوند گمراه‌کننده sha256).
 */
export function computeLocalFingerprint(input: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < input.length; i += 1) {
    const ch = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  const part1 = (h2 >>> 0).toString(16).padStart(8, '0');
  const part2 = (h1 >>> 0).toString(16).padStart(8, '0');
  return `local-id:${part1}${part2}`;
}
