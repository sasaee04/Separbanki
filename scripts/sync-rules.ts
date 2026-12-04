import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

const SOURCE_DIR = path.join(ROOT, 'shared/rules');
const TARGETS = [
  {
    dir: path.join(ROOT, 'android-app/app/src/main/assets'),
    files: ['rules.v1.json', 'rules.v1.sig', 'rules.pub.pem'],
  },
  {
    dir: path.join(ROOT, 'android-app/app/src/test/resources'),
    files: ['rules.v1.json', 'golden-cases.json'],
  },
  {
    dir: path.join(ROOT, 'ios-app/Shared/Resources'),
    files: ['rules.v1.json', 'rules.v1.sig', 'rules.pub.pem'],
  },
  {
    dir: path.join(ROOT, 'ios-app/Tests/Resources'),
    files: ['rules.v1.json', 'golden-cases.json'],
  },
];

// Validate rules JSON structure before syncing
const rulesRaw = fs.readFileSync(path.join(SOURCE_DIR, 'rules.v1.json'), 'utf-8');
const rules = JSON.parse(rulesRaw) as {
  schemaVersion?: number;
  version?: number;
  trustedDomains?: unknown[];
  brandKeywords?: unknown[];
  urgencyPatterns?: unknown[];
  apkPermissionWeights?: Record<string, unknown>;
};

if (
  rules.schemaVersion !== 1 ||
  typeof rules.version !== 'number' ||
  rules.version < 1 ||
  !Array.isArray(rules.trustedDomains) ||
  !Array.isArray(rules.brandKeywords) ||
  !Array.isArray(rules.urgencyPatterns) ||
  !rules.apkPermissionWeights
) {
  console.error('ERROR: shared/rules/rules.v1.json failed structural validation');
  process.exit(1);
}

for (const target of TARGETS) {
  fs.mkdirSync(target.dir, { recursive: true });
  for (const file of target.files) {
    const src = path.join(SOURCE_DIR, file);
    if (!fs.existsSync(src)) continue;
    fs.copyFileSync(src, path.join(target.dir, file));
  }
}

console.log(
  `Synced rules v${rules.version} (${rules.trustedDomains.length} domains) to Android & iOS bundled resources.`,
);
