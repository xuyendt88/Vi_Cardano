import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

const ROOT = process.cwd();

function toPosixRel(absPath) {
  return path.relative(ROOT, absPath).split(path.sep).join('/');
}

function resolveLocalModule(fromFileAbs, specifier) {
  if (!specifier.startsWith('.')) {
    return null;
  }
  const baseDir = path.dirname(fromFileAbs);
  const direct = path.resolve(baseDir, specifier);
  const candidates = [
    direct,
    `${direct}.ts`,
    `${direct}.tsx`,
    `${direct}.js`,
    `${direct}.mjs`,
    path.join(direct, 'index.ts'),
    path.join(direct, 'index.tsx'),
    path.join(direct, 'index.js'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c) && fs.statSync(c).isFile()) {
      return path.normalize(c);
    }
  }
  return null;
}

function inspectFileImportsAndCalls(fileAbs) {
  const sourceText = fs.readFileSync(fileAbs, 'utf8');
  const scriptKind = fileAbs.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : fileAbs.endsWith('.jsx')
      ? ts.ScriptKind.JSX
      : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(fileAbs, sourceText, ts.ScriptTarget.Latest, true, scriptKind);

  const runtimeSpecs = [];
  const networkCalls = [];

  function isTypeOnlyImport(node) {
    const clause = node.importClause;
    if (!clause) return false;
    if (clause.isTypeOnly) return true;
    if (
      !clause.name &&
      clause.namedBindings &&
      ts.isNamedImports(clause.namedBindings) &&
      clause.namedBindings.elements.length > 0 &&
      clause.namedBindings.elements.every((el) => el.isTypeOnly)
    ) {
      return true;
    }
    return false;
  }

  function isTypeOnlyExport(node) {
    if (node.isTypeOnly) return true;
    if (
      node.exportClause &&
      ts.isNamedExports(node.exportClause) &&
      node.exportClause.elements.length > 0 &&
      node.exportClause.elements.every((el) => el.isTypeOnly)
    ) {
      return true;
    }
    return false;
  }

  function visit(node) {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      if (!isTypeOnlyImport(node)) {
        runtimeSpecs.push(node.moduleSpecifier.text);
      }
    } else if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      if (!isTypeOnlyExport(node)) {
        runtimeSpecs.push(node.moduleSpecifier.text);
      }
    } else if (ts.isCallExpression(node)) {
      const expr = node.expression;
      if (ts.isIdentifier(expr) && expr.text === 'fetch') {
        networkCalls.push('fetch(...)');
      } else if (
        ts.isPropertyAccessExpression(expr) &&
        expr.name.text === 'sendBeacon'
      ) {
        networkCalls.push('navigator.sendBeacon(...)');
      }
    } else if (ts.isNewExpression(node)) {
      const expr = node.expression;
      if (
        ts.isIdentifier(expr) &&
        (expr.text === 'XMLHttpRequest' || expr.text === 'WebSocket' || expr.text === 'Function')
      ) {
        networkCalls.push(`new ${expr.text}(...)`);
      }
    }
    ts.forEachChild(node, visit);
  }

  visit(sf);
  return { sourceText, runtimeSpecs, networkCalls };
}

function collectRuntimeClosure(entryRelPaths) {
  const visitedFiles = new Set();
  const externalPackages = new Set();
  const networkHits = [];
  const queue = entryRelPaths.map((rel) => path.resolve(ROOT, rel));

  while (queue.length > 0) {
    const fileAbs = path.normalize(queue.shift());
    if (visitedFiles.has(fileAbs) || !fs.existsSync(fileAbs)) continue;
    visitedFiles.add(fileAbs);

    const { runtimeSpecs, networkCalls } = inspectFileImportsAndCalls(fileAbs);
    const rel = toPosixRel(fileAbs);
    for (const call of networkCalls) {
      networkHits.push(`${rel}: ${call}`);
    }

    for (const spec of runtimeSpecs) {
      if (spec.startsWith('.')) {
        const resolved = resolveLocalModule(fileAbs, spec);
        if (resolved && !visitedFiles.has(resolved)) {
          queue.push(resolved);
        }
      } else {
        externalPackages.add(spec);
      }
    }
  }

  return {
    files: Array.from(visitedFiles).map(toPosixRel).sort(),
    externalPackages: Array.from(externalPackages).sort(),
    networkHits,
  };
}

function walkSourceFiles(dirRel) {
  const results = [];
  const rootDir = path.resolve(ROOT, dirRel);
  if (!fs.existsSync(rootDir)) return results;

  const stack = [rootDir];
  while (stack.length > 0) {
    const cur = stack.pop();
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === 'dist') continue;
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (/\.(ts|tsx|js|mjs)$/.test(entry.name)) {
        results.push(full);
      }
    }
  }
  return results;
}

function main() {
  const failures = [];

  // 1) Chứng minh đồ thị cách ly HotApp & Extension (0% Private Key / 0% BIP-39)
  const hotClosure = collectRuntimeClosure(['src/HotApp.tsx']);
  const extClosure = collectRuntimeClosure([
    'extension/src/background.ts',
    'extension/src/popup.tsx',
    'extension/src/contentScript.ts',
    'extension/src/injected.ts',
  ]);

  const forbiddenInHotFiles = [
    'src/core/crypto.ts',
    'src/core/coldSigner.ts',
    'src/ColdApp.tsx',
    'src/screens/ColdWalletScreen.tsx',
  ];
  const forbiddenInHotPkgs = ['@scure/bip39', '@scure/bip39/wordlists/english'];

  for (const [label, closure] of [
    ['HotApp', hotClosure],
    ['Extension', extClosure],
  ]) {
    for (const f of forbiddenInHotFiles) {
      if (closure.files.includes(f)) {
        failures.push(`[HOT_ISOLATION_FAIL] ${label} kéo file mật mã lạnh vào runtime closure: ${f}`);
      }
    }
    for (const pkg of forbiddenInHotPkgs) {
      if (closure.externalPackages.includes(pkg)) {
        failures.push(`[HOT_ISOLATION_FAIL] ${label} kéo thư viện tạo/nhập mnemonic: ${pkg}`);
      }
    }
    if (closure.networkHits.some((h) => h.includes('new Function('))) {
      failures.push(`[CSP_VIOLATION] ${label} chứa new Function(...)`);
    }
  }

  // 2) Chứng minh đồ thị cách ly ColdApp (0% Network API / 0% Hot modules)
  const coldClosure = collectRuntimeClosure(['src/ColdApp.tsx']);
  const forbiddenInColdFiles = [
    'src/services/cardanoNode.ts',
    'src/HotApp.tsx',
    'src/screens/HotWalletScreen.tsx',
    'src/screens/StakingScreen.tsx',
  ];
  for (const f of forbiddenInColdFiles) {
    if (coldClosure.files.includes(f)) {
      failures.push(`[COLD_ISOLATION_FAIL] ColdApp kéo module online: ${f}`);
    }
  }
  const realNetworkHitsInCold = coldClosure.networkHits.filter(
    (h) => !h.includes('new Function(')
  );
  if (realNetworkHitsInCold.length > 0) {
    failures.push(
      `[COLD_NETWORK_API_FAIL] ColdApp closure gọi API mạng: ${realNetworkHitsInCold.join(', ')}`
    );
  }

  // 3) Quét toàn bộ src/ và extension/src/ chống rò rỉ xprv1... hay hardcoded TESTNET_MNEMONIC
  const sourceFiles = [...walkSourceFiles('src'), ...walkSourceFiles('extension/src')];
  for (const fileAbs of sourceFiles) {
    const content = fs.readFileSync(fileAbs, 'utf8');
    const rel = toPosixRel(fileAbs);
    if (/\bxprv1[0-9a-z]{50,}\b/i.test(content)) {
      failures.push(`[SECRET_SCAN_FAIL] Phát hiện chuỗi xprv1 nghi lộ khóa trong ${rel}`);
    }
    if (/TESTNET_MNEMONIC\s*=\s*['"][^'"]{20,}['"]/.test(content)) {
      failures.push(`[SECRET_SCAN_FAIL] Phát hiện TESTNET_MNEMONIC gán cứng trong ${rel}`);
    }
  }

  // 4) Kiểm tra lockfile & .npmrc chuỗi cung ứng (package-lock.json + ignore-scripts=true)
  const lockPath = path.join(ROOT, 'package-lock.json');
  if (!fs.existsSync(lockPath)) {
    failures.push('[SUPPLY_CHAIN_FAIL] Thiếu package-lock.json.');
  } else {
    const lockObj = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
    if (!lockObj.lockfileVersion || !lockObj.packages) {
      failures.push('[SUPPLY_CHAIN_FAIL] package-lock.json không hợp lệ.');
    }
  }
  const npmrcPath = path.join(ROOT, '.npmrc');
  if (!fs.existsSync(npmrcPath)) {
    failures.push('[SUPPLY_CHAIN_FAIL] Thiếu .npmrc với ignore-scripts=true chống worm npm.');
  } else {
    const npmrcText = fs.readFileSync(npmrcPath, 'utf8');
    if (!/^\s*ignore-scripts\s*=\s*true\b/m.test(npmrcText)) {
      failures.push('[SUPPLY_CHAIN_FAIL] .npmrc phải đặt ignore-scripts=true để chặn script ngầm.');
    }
  }

  // 5) Kiểm tra Extension SHA256SUMS.txt khớp từng byte
  const sumsPath = path.join(ROOT, 'extension/dist/SHA256SUMS.txt');
  if (!fs.existsSync(sumsPath)) {
    failures.push('[BUNDLE_FAIL] Thiếu extension/dist/SHA256SUMS.txt.');
  } else {
    const lines = fs
      .readFileSync(sumsPath, 'utf8')
      .trim()
      .split(/\r?\n/)
      .filter(Boolean);
    for (const line of lines) {
      const m = /^([0-9a-f]{64})\s+(\S+)\s+\((\d+)\s+bytes\)$/.exec(line.trim());
      if (!m) {
        failures.push(`[BUNDLE_FAIL] Dòng SHA256SUMS sai định dạng: ${line}`);
        continue;
      }
      const [, expectedSha, relPath] = m;
      const abs = path.join(ROOT, relPath);
      if (!fs.existsSync(abs)) {
        failures.push(`[BUNDLE_FAIL] Thiếu file bundle: ${relPath}`);
        continue;
      }
      const actualSha = crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex');
      if (actualSha !== expectedSha) {
        failures.push(`[BUNDLE_FAIL] Sai lệch SHA-256 ở ${relPath}`);
      }
    }
  }

  console.log('=== STATIC SECURITY AUDIT GATE ===');
  console.log(`• ColdApp runtime closure: ${coldClosure.files.length} files`);
  console.log(`• HotApp runtime closure: ${hotClosure.files.length} files`);
  console.log(`• Extension runtime closure: ${extClosure.files.length} files`);
  console.log(`• Secret scan: ${sourceFiles.length} source files scanned`);

  if (failures.length > 0) {
    console.error('\nSECURITY AUDIT FAILED:');
    for (const f of failures) {
      console.error(`  - ${f}`);
    }
    process.exit(1);
  }

  console.log('• ColdApp isolation: 0 network calls, 0 Hot modules');
  console.log('• HotApp & Extension isolation: 0 crypto/bip39/coldSigner modules');
  console.log('• Supply-chain lockfile, .npmrc (ignore-scripts) & Extension SHA256SUMS: PASS');
  console.log('AUDIT_GATE_OK: Toàn bộ chốt cách ly bảo mật & chuỗi cung ứng đều đạt!');
}

main();
