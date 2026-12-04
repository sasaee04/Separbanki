import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const RULES_PATH = path.join(ROOT, 'shared/rules/rules.v1.json');
const SIG_PATH = path.join(ROOT, 'shared/rules/rules.v1.sig');
const PUB_PATH = path.join(ROOT, 'shared/rules/rules.pub.pem');

const args = new Set(process.argv.slice(2));

if (args.has('--keygen')) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  fs.writeFileSync(PUB_PATH, publicKey, 'utf-8');
  console.log('Wrote Ed25519 public key to shared/rules/rules.pub.pem');
  console.log('Store the following private key ONLY in RULES_SIGNING_PRIVATE_KEY (never commit it):');
  console.log(Buffer.from(privateKey, 'utf-8').toString('base64'));
  process.exit(0);
}

const rawEnvKey = process.env.RULES_SIGNING_PRIVATE_KEY?.trim();
let privateKeyPem: string;

if (rawEnvKey) {
  privateKeyPem = rawEnvKey.includes('BEGIN PRIVATE KEY')
    ? rawEnvKey.replace(/\\n/g, '\n')
    : Buffer.from(rawEnvKey, 'base64').toString('utf-8');
} else if (args.has('--ephemeral')) {
  // Generates a fresh keypair, updates public key + signature, and discards the private key (never written to disk)
  const pair = crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  fs.writeFileSync(PUB_PATH, pair.publicKey, 'utf-8');
  privateKeyPem = pair.privateKey;
} else {
  console.error(
    'ERROR: Set RULES_SIGNING_PRIVATE_KEY (PEM or base64 PKCS8) to sign shared/rules/rules.v1.json, or pass --keygen / --ephemeral.',
  );
  process.exit(1);
}

const payload = fs.readFileSync(RULES_PATH);
const keyObj = crypto.createPrivateKey(privateKeyPem);
const signature = crypto.sign(null, payload, keyObj).toString('base64');
fs.writeFileSync(SIG_PATH, `${signature}\n`, 'utf-8');

if (fs.existsSync(PUB_PATH)) {
  const pubPem = fs.readFileSync(PUB_PATH, 'utf-8');
  const valid = crypto.verify(null, payload, crypto.createPublicKey(pubPem), Buffer.from(signature, 'base64'));
  if (!valid) {
    console.error('ERROR: Generated signature did not verify against shared/rules/rules.pub.pem');
    process.exit(1);
  }
}

console.log('Signed shared/rules/rules.v1.json -> shared/rules/rules.v1.sig (Ed25519 verified)');
