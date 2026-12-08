import http from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SixShieldProtection } from './SixShieldProtection.js';

const root = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(root, 'public');
const PORT = Number(process.env.PORT || 3000);
const MAX_BODY = 1024 * 1024;

// Shield 6 - secure headers on every response
const { headers } = SixShieldProtection();
const security = Object.fromEntries(headers.map(({ key, value }) => [key, value]));

// Shields 1, 3 and 4 - inspect the request before anything is served
const PATTERNS = [
  { shield: '1 (XSS)', re: /<\s*script|javascript\s*:|on(error|load|click)\s*=/i },
  { shield: '3 (SQL Injection)', re: /(\bunion\b[\s\S]{0,40}\bselect\b|'\s*or\s*'?1'?\s*=\s*'?1|\bdrop\s+table\b|\bdelete\s+from\b)/i },
  { shield: '4 (Fake Login)', re: /(wp-login\.php|\/phpmyadmin|\/admin\/login|\/\.env\b|\/wp-admin)/i },
];

// Shield 2 - refuse executable / script uploads and oversized bodies
const BLOCKED_UPLOADS = /(application\/(x-msdownload|x-msdos-program|vnd\.microsoft\.portable-executable|octet-stream)|text\/x-(sh|php|python))/i;

// Shield 5 - block known attack tools and throttle abusive clients
const BOT_UA = /(sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|acunetix|nessus)/i;
const hits = new Map();
const WINDOW = 60_000;
const LIMIT = 120;

function isFlooding(ip) {
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((t) => now - t < WINDOW);
  recent.push(now);
  hits.set(ip, recent);
  return recent.length > LIMIT;
}

function send(res, status, body, type = 'text/plain; charset=utf-8') {
  res.writeHead(status, { ...security, 'Content-Type': type, 'Cache-Control': 'no-store' });
  res.end(body);
}

async function sendFile(res, name, type) {
  try {
    const body = await readFile(path.join(publicDir, name));
    send(res, 200, body, type);
  } catch {
    send(res, 500, 'Unable to load page');
  }
}

const server = http.createServer(async (req, res) => {
  const ip = req.socket.remoteAddress || 'unknown';
  if (isFlooding(ip)) return send(res, 429, 'Too many requests - Shield 5 blocked this client.');

  const ua = String(req.headers['user-agent'] || '');
  if (BOT_UA.test(ua)) return send(res, 403, 'Bot traffic blocked - Shield 5.');

  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  let raw = url.pathname + url.search;

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    const type = String(req.headers['content-type'] || '');
    if (BLOCKED_UPLOADS.test(type)) return send(res, 403, 'Upload blocked - Shield 2.');

    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > MAX_BODY) return send(res, 413, 'Payload too large - Shield 2.');
      chunks.push(chunk);
    }
    raw += '\n' + Buffer.concat(chunks).toString('utf8');
  }

  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    // keep the raw form when the encoding is malformed
  }

  for (const { shield, re } of PATTERNS) {
    if (re.test(decoded)) return send(res, 403, `Blocked by Shield ${shield}.`);
  }

  if (url.pathname === '/') return sendFile(res, 'index.html', 'text/html; charset=utf-8');
  if (url.pathname === '/styles.css') return sendFile(res, 'styles.css', 'text/css; charset=utf-8');
  return send(res, 404, 'Not found');
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`BrandBase listening on http://0.0.0.0:${PORT}`);
});
