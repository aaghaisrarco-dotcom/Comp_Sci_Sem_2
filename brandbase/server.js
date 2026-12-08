import http from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SixShieldProtection } from './SixShieldProtection.js';
import {
  init,
  getSettings,
  getEvents,
  saveSettings,
  recordEvent,
  stats,
  SHIELDS,
  getBlacklist,
  addBlockedIp,
  removeBlockedIp,
  isBlocked,
  getActivity,
  recordActivity,
} from './store.js';
import { buildAlerts, buildActivity, buildHealth } from './insights.js';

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
  '/blocked-ips': 'blocked-ips.html',
  '/system-alerts': 'system-alerts.html',
  '/activity-overview': 'activity-overview.html',
  '/security-health': 'security-health.html',
};

const ASSETS = {
  '/styles.css': 'text/css; charset=utf-8',
  '/common.js': 'text/javascript; charset=utf-8',
  '/dashboard.js': 'text/javascript; charset=utf-8',
  '/event-logs.js': 'text/javascript; charset=utf-8',
  '/shield-settings.js': 'text/javascript; charset=utf-8',
  '/threat-reports.js': 'text/javascript; charset=utf-8',
  '/blocked-ips.js': 'text/javascript; charset=utf-8',
  '/system-alerts.js': 'text/javascript; charset=utf-8',
  '/activity-overview.js': 'text/javascript; charset=utf-8',
  '/security-health.js': 'text/javascript; charset=utf-8',
};

// Addresses that can never be blacklisted, so the app cannot lock itself out
const LOOPBACK = new Set(['127.0.0.1', '0.0.0.0', '::1', 'localhost']);

function normalizeIp(value) {
  const ip = String(value || '').trim();
  if (!ip || ip.length > 45) return null;
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
    return ip.split('.').every((part) => Number(part) <= 255) ? ip : null;
  }
  if (ip.includes(':') && /^[0-9a-fA-F:]{2,45}$/.test(ip)) return ip;
  return null;
}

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
    return true;
  } catch {
    respond(res, 500, 'Unable to load page');
    return false;
  }
}

const server = http.createServer(async (req, res) => {
  const settings = getSettings();
  const ip = req.socket.remoteAddress || 'unknown';
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathName = url.pathname;

  if (isBlocked(ip)) {
    recordEvent({ shield: 5, ip, method: req.method, path: pathName, detail: 'Blacklisted client address' });
    return respond(res, 403, 'Blocked by Shield 5.');
  }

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

  if (pathName === '/api/blocked-ips') {
    if (req.method === 'GET') return json(res, 200, { blocked: getBlacklist() });

    if (req.method === 'POST') {
      let payload;
      try {
        payload = JSON.parse(bodyText || '{}');
      } catch {
        return json(res, 400, { error: 'Invalid JSON body' });
      }

      const ip = normalizeIp(payload.ip);
      if (!ip) return json(res, 400, { error: 'Enter a valid IPv4 or IPv6 address.' });
      if (LOOPBACK.has(ip.toLowerCase())) {
        return json(res, 400, { error: 'The local host address cannot be blocked.' });
      }

      const reason = String(payload.reason || '').trim().slice(0, 120);
      const entry = addBlockedIp({ ip, reason });
      if (!entry) return json(res, 409, { error: `${ip} is already on the blacklist.` });
      return json(res, 201, { entry, blocked: getBlacklist() });
    }

    if (req.method === 'DELETE') {
      const ip = normalizeIp(url.searchParams.get('ip'));
      if (!ip) return json(res, 400, { error: 'A valid address is required.' });
      if (!removeBlockedIp(ip)) return json(res, 404, { error: `${ip} is not on the blacklist.` });
      return json(res, 200, { blocked: getBlacklist() });
    }

    return json(res, 405, { error: 'Method not allowed' });
  }

  if (pathName === '/api/alerts') {
    const limit = Math.min(200, Math.max(1, Number(url.searchParams.get('limit')) || 50));
    return json(res, 200, {
      alerts: buildAlerts({ events: getEvents(200), blacklist: getBlacklist() }, limit),
    });
  }

  if (pathName === '/api/activity') {
    const limit = Math.min(200, Math.max(1, Number(url.searchParams.get('limit')) || 100));
    return json(res, 200, buildActivity(getActivity(200), limit));
  }

  if (pathName === '/api/health') {
    return json(res, 200, buildHealth({
      settings,
      events: getEvents(500),
      blacklist: getBlacklist(),
      headerCount: headers.length,
    }));
  }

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

  if (PAGES[pathName]) {
    const served = await sendFile(res, PAGES[pathName], 'text/html; charset=utf-8');
    if (served) {
      recordActivity({ ip, path: pathName, userAgent: req.headers['user-agent'] });
    }
    return;
  }
  if (ASSETS[pathName]) return sendFile(res, pathName.slice(1), ASSETS[pathName]);
  return respond(res, 404, 'Not found');
});

await init();
server.listen(PORT, '0.0.0.0', () => {
  console.log(`BrandBase listening on http://0.0.0.0:${PORT}`);
});
