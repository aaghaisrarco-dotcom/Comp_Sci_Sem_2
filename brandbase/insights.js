// BrandBase - derived views for the alerts feed, activity log and health report

import { SHIELDS } from './store.js';

const HOUR = 3600_000;

const SEVERITY = {
  1: 'high',
  2: 'critical',
  3: 'critical',
  4: 'medium',
  5: 'medium',
  6: 'low',
};

export function buildAlerts({ events, blacklist }, limit = 50) {
  const alerts = events.map((event) => ({
    id: event.id,
    time: event.time,
    severity: SEVERITY[event.shield] || 'low',
    title: event.shieldName || `Shield ${event.shield}`,
    detail: event.detail,
    ip: event.ip,
    path: event.path,
  }));

  for (const entry of blacklist) {
    alerts.push({
      id: `blacklist-${entry.ip}`,
      time: entry.time,
      severity: 'info',
      title: 'Address added to blacklist',
      detail: `${entry.ip} — ${entry.reason}`,
      ip: entry.ip,
      path: '—',
    });
  }

  alerts.sort((a, b) => new Date(b.time).getTime() - new Date(a.time).getTime());
  return alerts.slice(0, limit);
}

export function buildActivity(activity, limit = 100) {
  const hourAgo = Date.now() - HOUR;
  const dayAgo = Date.now() - 24 * HOUR;

  const perIp = {};
  for (const entry of activity) {
    if (new Date(entry.time).getTime() < hourAgo) continue;
    perIp[entry.ip] = (perIp[entry.ip] || 0) + 1;
  }

  const entries = activity.slice(0, limit).map((entry) => ({
    ...entry,
    repeated: (perIp[entry.ip] || 0) >= 25,
  }));

  return {
    entries,
    sessions24h: activity.filter((entry) => new Date(entry.time).getTime() >= dayAgo).length,
    uniqueClients: new Set(activity.map((entry) => entry.ip)).size,
    flagged: Object.entries(perIp)
      .filter(([, hits]) => hits >= 25)
      .map(([ip]) => ip),
  };
}

export function buildHealth({ settings, events, blacklist, headerCount }) {
  const modules = Object.entries(SHIELDS).map(([id, name]) => ({
    id: Number(id),
    name,
    status: settings.shields[id] ? 'ok' : 'off',
  }));

  const blocked24h = events.filter(
    (event) => Date.now() - new Date(event.time).getTime() < 24 * HOUR,
  ).length;

  const checks = [
    {
      name: 'Security headers',
      status: headerCount >= 6 ? 'ok' : 'warn',
      detail: `${headerCount} of 6 protective headers are sent with every response.`,
    },
    {
      name: 'Rate limiting',
      status: settings.thresholds.rateLimitPerMin <= 120 ? 'ok' : 'warn',
      detail: `Shield 5 allows ${settings.thresholds.rateLimitPerMin} requests per minute per client.`,
    },
    {
      name: 'Upload size limit',
      status: settings.thresholds.maxBodyKB <= 1024 ? 'ok' : 'warn',
      detail: `Requests larger than ${settings.thresholds.maxBodyKB} KB are refused.`,
    },
    {
      name: 'IP blacklist',
      status: blacklist.length ? 'ok' : 'warn',
      detail: blacklist.length
        ? `${blacklist.length} address${blacklist.length === 1 ? '' : 'es'} blocked.`
        : 'No addresses are blocked yet.',
    },
  ];

  const recommendations = [];
  for (const module of modules) {
    if (module.status !== 'ok') recommendations.push(`Enable Shield ${module.id} — ${module.name}.`);
  }
  if (headerCount < 6) recommendations.push('Restore the full set of six security headers.');
  if (settings.thresholds.rateLimitPerMin > 120) {
    recommendations.push('Lower the rate limit to 120 requests per minute or less.');
  }
  if (settings.thresholds.maxBodyKB > 1024) {
    recommendations.push('Reduce the upload limit to 1 MB or less.');
  }
  if (!blacklist.length) recommendations.push('Add repeat offenders to the blocked IP list.');
  if (blocked24h >= 50) {
    recommendations.push(`Review the event log: ${blocked24h} attacks were blocked in the last 24 hours.`);
  }

  const items = [...modules, ...checks];
  const ok = items.filter((item) => item.status === 'ok').length;

  return {
    score: Math.round((ok / items.length) * 100),
    ok,
    total: items.length,
    modules,
    checks,
    recommendations,
    blocked24h,
  };
}
