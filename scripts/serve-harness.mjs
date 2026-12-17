import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const HOST = '127.0.0.1';
const PORT = 4174;
const ROOT = process.cwd();
const HARNESS_DIR = path.resolve(ROOT, 'web-harness');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

const server = http.createServer((req, res) => {
  const reqUrl = new URL(req.url || '/', `http://${HOST}:${PORT}`);
  let relPath = decodeURIComponent(reqUrl.pathname);

  if (relPath === '/' || relPath === '/web-harness' || relPath === '/web-harness/') {
    relPath = '/web-harness/index.html';
  }

  if (!relPath.startsWith('/web-harness/')) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('403 Forbidden: Chi cho phep truy cap thu muc /web-harness/');
    return;
  }

  const subPath = relPath.slice('/web-harness/'.length);
  const absPath = path.resolve(HARNESS_DIR, subPath);

  if (!absPath.startsWith(HARNESS_DIR + path.sep) || !fs.existsSync(absPath) || fs.statSync(absPath).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('404 Not Found');
    return;
  }

  const ext = path.extname(absPath).toLowerCase();
  res.writeHead(200, {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': 'no-store',
  });
  fs.createReadStream(absPath).pipe(res);
});

server.listen(PORT, HOST, () => {
  console.log(`Vi_Cardano Local Harness & Pentest Server dang chay tai http://${HOST}:${PORT}`);
  console.log(`• dApp Pentest Extension: http://${HOST}:${PORT}/web-harness/pentest-dapp.html`);
  console.log(`• Vi Nong (Watch-Only):   http://${HOST}:${PORT}/web-harness/hot.html`);
  console.log(`• Vi Lanh (Air-Gapped):   http://${HOST}:${PORT}/web-harness/cold.html`);
  console.log(`• UI Harness 2 Vi (Dev):  http://${HOST}:${PORT}/web-harness/index.html`);
  console.log('Nhan Ctrl+C de dung server.');
});
