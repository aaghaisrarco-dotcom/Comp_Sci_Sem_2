import http from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SixShieldProtection } from './SixShieldProtection.js';
import { init, getSettings, getEvents, saveSettings, recordEvent, stats, SHIELDS } from './store.js';

const root = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(root, 'public');
const PORT = Number(process.env.PORT || 3000);
const HARD_BODY_LIMIT = 5 * 1024 * 1024;

// Shield 6 - secure headers on every response
const { headers } = SixShieldProtection();
const secureHeaders = Object.fromEntries(headers.map(({ key, value }) => [key, value]));

// Shields 1, 3 and 4 - inspect the request before anything is served
const XSS = /<\s*script|javascript\s*:|on(error|load|click)\s*=/i;
const SQLI = /(\bunion\b[\s\S]{0,40}\bselect\b|'\s*or\s*'?1'?\s*=\s*'?1|\bdrop\s+table\b|\bdelete\s+from\b)/i;
const FAKE_LOGIN = /(wp-login\.php|\/phpmyadmin|\/admin\/login|\/\.env\b|\/wp-admin)/i;

// Shield 2 - refuse executable / script uploads and oversized bodies
const BLOCKED_UPLOADS = /(application\/(x-msdownload|x-msdos-program|vnd\.microsoft\.portable-executable|octet-stream)|text\/x-(sh|php|python))/i;

// Shield 5 - block known attack tools and throttle abusive clients
const BOT_UA = /(sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|acunetix|nessus)/i;

const PAGES = {
  '/': 'index.html',
  '/security-dashboard': 'security-dashboard.html',
  '/event-logs': 'event-logs.html',
  '/shield-settings': 'shield-settings.html',
  '/threat-reports': 'threat-reports.html',
};

const ASSETS = {
  '/styles.css': 'text/css; charset=utf-8',
  '/common.js': 'text/javascript; charset=utf-8',
  '/dashboard.js': 'text/javascript; charset=utf-8',
  '/event-logs.js': 'text/javascript; charset=utf-8',
  '/shield-settings.js': 'text/javascript; charset=utf-8',
  '/threat-reports.js': 'text/javascript; charset=utf-8',
};

const hits = new Map();
const WINDOW = 60_000;

function isFlooding(ip, limit) {
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((t) => now - t < WINDOW);
  recent.push(now);
  hits.set(ip, recent);
  return recent.length > limit;
}

function respond(res, status, body, type = 'text/plain; charset=utf-8') {
  const { shields } = getSettings();
  res.writeHead(status, {
    ...(shields[6] ? secureHeaders : {}),
    'Content-Type': type,
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function json(res, status, data) {
  respond(res, status, JSON.stringify(data), 'application/json; charset=utf-8');
}

function block(res, req, shield, pathName, detail) {
  recordEvent({
    shield,
    ip: req.socket.remoteAddress || 'unknown',
    method: req.method,
    path: pathName,
    detail,
  });
  respond(res, 403, `Blocked by Shield ${shield}.`);
}

async function sendFile(res, name, type) {
  try {
    const body = await readFile(path.join(publicDir, name));
    respond(res, 200, body, type);
  } catch {
    respond(res, 500, 'Unable to load page');
  }
}

const server = http.createServer(async (req, res) => {
  const settings = getSettings();
  const ip = req.socket.remoteAddress || 'unknown';
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathName = url.pathname;

  if (settings.shields[5]) {
    const ua = String(req.headers['user-agent'] || '');
    if (BOT_UA.test(ua)) return block(res, req, 5, pathName, `Attack tool user-agent: ${ua}`);
    if (isFlooding(ip, settings.thresholds.rateLimitPerMin)) return block(res, req, 5, pathName, 'Rate limit exceeded');
  }

  let raw = pathName + url.search;
  let bodyText = '';

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    const type = String(req.headers['content-type'] || '');
    if (settings.shields[2] && BLOCKED_UPLOADS.test(type)) {
      return block(res, req, 2, pathName, `Blocked upload type: ${type}`);
    }

    const max = settings.shields[2] ? settings.thresholds.maxBodyKB * 1024 : HARD_BODY_LIMIT;
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > max) return block(res, req, 2, pathName, 'Payload larger than allowed threshold');
      chunks.push(chunk);
    }
    bodyText = Buffer.concat(chunks).toString('utf8');
    raw += `\n${bodyText}`;
  }

  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    // malformed encoding: inspect the raw form
  }

  if (settings.shields[1] && XSS.test(decoded)) return block(res, req, 1, pathName, 'Script payload detected');
  if (settings.shields[3] && SQLI.test(decoded)) return block(res, req, 3, pathName, 'SQL injection pattern detected');
  if (settings.shields[4] && FAKE_LOGIN.test(decoded)) return block(res, req, 4, pathName, 'Fake login probe');

  if (pathName === '/api/state') {
    return json(res, 200, { settings, events: getEvents(50), stats: stats(24), shields: SHIELDS });
  }

  if (pathName === '/api/events') {
    const limit = Math.min(500, Math.max(1, Number(url.searchParams.get('limit')) || 200));
    return json(res, 200, { events: getEvents(limit), shields: SHIELDS });
  }

  if (pathName === '/api/settings') {
    if (req.method === 'GET') return json(res, 200, settings);

    if (req.method === 'PUT' || req.method === 'POST') {
      let next;
      try {
        next = JSON.parse(bodyText || '{}');
      } catch {
        return json(res, 400, { error: 'Invalid JSON body' });
      }

      const merged = {
        shields: { ...settings.shields },
        thresholds: { ...settings.thresholds },
      };

      for (const [key, value] of Object.entries(next.shields || {})) {
        if (SHIELDS[key]) merged.shields[key] = Boolean(value);
      }

      const rate = Number(next.thresholds?.rateLimitPerMin);
      const size = Number(next.thresholds?.maxBodyKB);
      if (Number.isFinite(rate)) merged.thresholds.rateLimitPerMin = Math.min(10000, Math.max(10, Math.round(rate)));
      if (Number.isFinite(size)) merged.thresholds.maxBodyKB = Math.min(102400, Math.max(16, Math.round(size)));

      saveSettings(merged);
      return json(res, 200, merged);
    }

    return json(res, 405, { error: 'Method not allowed' });
  }

  if (PAGES[pathName]) return sendFile(res, PAGES[pathName], 'text/html; charset=utf-8');
  if (ASSETS[pathName]) return sendFile(res, pathName.slice(1), ASSETS[pathName]);
  return respond(res, 404, 'Not found');
});

await init();
server.listen(PORT, '0.0.0.0', () => {
  console.log(`BrandBase listening on http://0.0.0.0:${PORT}`);
});
