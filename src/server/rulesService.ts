import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface SignedRulesArtifact {
  rawJson: string;
  version: number;
  etag: string;
  signatureBase64: string;
  publicKeyPem: string;
}

export function loadSignedRulesArtifact(rootDir: string = process.cwd()): SignedRulesArtifact {
  const rulesPath = path.resolve(rootDir, 'shared/rules/rules.v1.json');
  const sigPath = path.resolve(rootDir, 'shared/rules/rules.v1.sig');
  const pubPath = path.resolve(rootDir, 'shared/rules/rules.pub.pem');

  const rawJson = fs.readFileSync(rulesPath, 'utf-8');
  const parsed = JSON.parse(rawJson) as { version?: number };
  const version = typeof parsed.version === 'number' ? parsed.version : 1;
  const etagHash = crypto.createHash('sha256').update(rawJson, 'utf-8').digest('hex').slice(0, 24);
  const etag = `"rules-v${version}-${etagHash}"`;

  const signatureBase64 = fs.existsSync(sigPath) ? fs.readFileSync(sigPath, 'utf-8').trim() : '';
  const publicKeyPem = fs.existsSync(pubPath) ? fs.readFileSync(pubPath, 'utf-8').trim() : '';

  return {
    rawJson,
    version,
    etag,
    signatureBase64,
    publicKeyPem,
  };
}

export function verifyDetachedEd25519Signature(
  rawJson: string,
  signatureBase64: string,
  publicKeyPem: string,
): boolean {
  if (!signatureBase64 || !publicKeyPem) return false;
  try {
    return crypto.verify(
      null,
      Buffer.from(rawJson, 'utf-8'),
      crypto.createPublicKey(publicKeyPem),
      Buffer.from(signatureBase64, 'base64'),
    );
  } catch {
    return false;
  }
}
