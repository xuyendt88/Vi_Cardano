import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const TARGET_FILES = [
  'extension/dist/background.js',
  'extension/dist/contentScript.js',
  'extension/dist/injected.js',
  'extension/dist/popup.js',
  'web-harness/bundle.js',
];

const SUMS_PATH = path.join(ROOT, 'extension/dist/SHA256SUMS.txt');
const FORBIDDEN_EXT_PATTERNS = [
  /mnemonicToEntropy/i,
  /generateMnemonic/i,
  /\.to_raw_key\(/i,
];

function sha256File(filePath) {
  const buf = fs.readFileSync(filePath);
  return {
    sha256: crypto.createHash('sha256').update(buf).digest('hex'),
    bytes: buf.length,
    text: buf.toString('utf8'),
  };
}

function main() {
  const isCheckMode = process.argv.includes('--check');
  const lines = [];

  for (const rel of TARGET_FILES) {
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) {
      console.error(`MISSING_ARTIFACT: ${rel}`);
      process.exit(1);
    }
    const { sha256, bytes, text } = sha256File(abs);
    if (rel.startsWith('extension/dist/')) {
      for (const pat of FORBIDDEN_EXT_PATTERNS) {
        if (pat.test(text)) {
          console.error(`SECURITY_SCAN_FAILED (${rel}): Phát hiện mẫu cấm ${pat}`);
          process.exit(1);
        }
      }
    }
    lines.push(`${sha256}  ${rel} (${bytes} bytes)`);
  }

  const content = lines.join('\n') + '\n';
  if (isCheckMode) {
    if (!fs.existsSync(SUMS_PATH)) {
      console.error('MISSING_SHA256SUMS: Chưa có extension/dist/SHA256SUMS.txt');
      process.exit(1);
    }
    const existing = fs.readFileSync(SUMS_PATH, 'utf8');
    if (existing !== content) {
      console.error('SHA256_MISMATCH: Nội dung bundle không khớp SHA256SUMS.txt!');
      process.exit(1);
    }
    console.log('SHA256_VERIFY_OK: Toàn bộ bundle khớp chữ ký SHA-256.');
  } else {
    fs.writeFileSync(SUMS_PATH, content, 'utf8');
    console.log('SHA256_SUMS_WRITTEN:');
    console.log(content.trimEnd());
  }
}

main();
