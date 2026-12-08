import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = process.env.DATA_DIR || path.join(here, '.data');
const FILE = path.join(DATA_DIR, 'store.json');
const MAX_EVENTS = 500;
const MAX_BLACKLIST = 500;
const MAX_ACTIVITY = 200;

export const SHIELDS = {
  1: 'XSS Protection',
  2: 'Virus / Malicious File Block',
  3: 'SQL Injection Block',
  4: 'Fake Login Block',
  5: 'Spam & Bot Block',
  6: 'Secure Headers',
};

const defaults = () => ({
  settings: {
    shields: { 1: true, 2: true, 3: true, 4: true, 5: true, 6: true },
    thresholds: { rateLimitPerMin: 120, maxBodyKB: 1024 },
  },
  events: [],
  blacklist: [],
  activity: [],
});

let state = defaults();
let timer = null;

export async function init() {
  try {
    const parsed = JSON.parse(await readFile(FILE, 'utf8'));
    const base = defaults();
    state = {
      settings: {
        shields: { ...base.settings.shields, ...(parsed.settings?.shields || {}) },
        thresholds: { ...base.settings.thresholds, ...(parsed.settings?.thresholds || {}) },
      },
      events: Array.isArray(parsed.events) ? parsed.events.slice(0, MAX_EVENTS) : [],
      blacklist: Array.isArray(parsed.blacklist) ? parsed.blacklist.slice(0, MAX_BLACKLIST) : [],
      activity: Array.isArray(parsed.activity) ? parsed.activity.slice(0, MAX_ACTIVITY) : [],
    };
  } catch {
    // first run: keep the defaults
  }
}

function persist() {
  clearTimeout(timer);
  timer = setTimeout(async () => {
    try {
      await mkdir(DATA_DIR, { recursive: true });
      await writeFile(FILE, JSON.stringify(state));
    } catch (error) {
      console.error('Could not save store:', error.message);
    }
  }, 200);
  if (timer.unref) timer.unref();
}

export const getSettings = () => state.settings;
export const getEvents = (limit = 200) => state.events.slice(0, limit);

export function saveSettings(next) {
  state.settings = next;
  persist();
}

export function recordEvent({ shield, ip, method, path: target, detail }) {
  state.events.unshift({
    id: `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`,
    time: new Date().toISOString(),
    shield,
    shieldName: SHIELDS[shield],
    ip,
    method,
    path: target,
    detail,
  });
  if (state.events.length > MAX_EVENTS) state.events.length = MAX_EVENTS;
  persist();
}

export const getBlacklist = () => state.blacklist;
export const isBlocked = (ip) => state.blacklist.some((entry) => entry.ip === ip);

export function addBlockedIp({ ip, reason }) {
  if (isBlocked(ip)) return null;
  const entry = { ip, reason: reason || 'Manual block', time: new Date().toISOString() };
  state.blacklist.unshift(entry);
  if (state.blacklist.length > MAX_BLACKLIST) state.blacklist.length = MAX_BLACKLIST;
  persist();
  return entry;
}

export function removeBlockedIp(ip) {
  const before = state.blacklist.length;
  state.blacklist = state.blacklist.filter((entry) => entry.ip !== ip);
  if (state.blacklist.length === before) return false;
  persist();
  return true;
}

export const getActivity = (limit = 200) => state.activity.slice(0, limit);

export function recordActivity({ ip, path: target, userAgent }) {
  state.activity.unshift({
    id: `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`,
    time: new Date().toISOString(),
    ip,
    page: target,
    userAgent: String(userAgent || 'unknown').slice(0, 160),
  });
  if (state.activity.length > MAX_ACTIVITY) state.activity.length = MAX_ACTIVITY;
  persist();
}

export function stats(hours = 24) {
  const now = Date.now();
  const currentHour = new Date(now);
  currentHour.setMinutes(0, 0, 0);

  const buckets = [];
  for (let i = hours - 1; i >= 0; i--) {
    buckets.push({ start: new Date(currentHour.getTime() - i * 3600_000).toISOString(), count: 0 });
  }

  const byShield = {};
  let total = 0;
  const windowStart = now - hours * 3600_000;

  for (const event of state.events) {
    const time = new Date(event.time).getTime();
    if (time < windowStart) continue;
    byShield[event.shield] = (byShield[event.shield] || 0) + 1;
    total++;
    for (let i = buckets.length - 1; i >= 0; i--) {
      if (time >= new Date(buckets[i].start).getTime()) {
        buckets[i].count++;
        break;
      }
    }
  }

  return { buckets, byShield, total, hours };
}
