import { describe, expect, it } from 'vitest';
import { computeLocalFingerprint, sha256FromBytes, sha256FromFile, sha256FromText } from './hash';

describe('Real Web Crypto SHA-256 hashing & local fingerprint (hash.ts)', () => {
  it('computes NIST-standard SHA-256 digest for empty string and "abc"', async () => {
    const emptyHash = await sha256FromText('');
    expect(emptyHash).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');

    const abcHash = await sha256FromText('abc');
    expect(abcHash).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  it('computes real SHA-256 from raw Uint8Array bytes and Blob/File contents', async () => {
    const bytes = new TextEncoder().encode('separ-banki-apk-sample-bytes');
    const bytesHash = await sha256FromBytes(bytes);
    expect(bytesHash).toMatch(/^[a-f0-9]{64}$/);

    const blob = new Blob([bytes], { type: 'application/vnd.android.package-archive' });
    const fileHash = await sha256FromFile(blob);
    expect(fileHash).toBe(bytesHash);
  });

  it('computeLocalFingerprint uses non-misleading local-id prefix (never sha256:)', () => {
    const fp1 = computeLocalFingerprint('test-input');
    const fp2 = computeLocalFingerprint('test-input');
    const fp3 = computeLocalFingerprint('other-input');

    expect(fp1).toMatch(/^local-id:[a-f0-9]{16}$/);
    expect(fp1.startsWith('sha256:')).toBe(false);
    expect(fp1).toBe(fp2);
    expect(fp1).not.toBe(fp3);
  });
});
