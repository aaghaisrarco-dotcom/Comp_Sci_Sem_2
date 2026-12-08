import { el, getJSON } from '/common.js';

const NAMES = {
  1: 'XSS Protection',
  2: 'Virus / Malicious File Block',
  3: 'SQL Injection Block',
  4: 'Fake Login Block',
  5: 'Spam & Bot Block',
  6: 'Secure Headers',
};

const NS = 'http://www.w3.org/2000/svg';

function svgEl(name, attrs, text) {
  const node = document.createElementNS(NS, name);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  if (text !== undefined) node.textContent = text;
  return node;
}

function statCard(label, value) {
  const card = el('article', 'card');
  card.append(el('span', 'stat-value', value), el('span', 'stat-label', label));
  return card;
}

function renderSummary(data) {
  const box = document.getElementById('summary');
  box.replaceChildren();

  const active = [1, 2, 3, 4, 5, 6].filter((n) => data.settings.shields[n]).length;
  let top = 'None yet';
  let topCount = 0;
  for (const [n, count] of Object.entries(data.stats.byShield)) {
    if (count > topCount) {
      topCount = count;
      top = NAMES[n] || `Shield ${n}`;
    }
  }

  box.append(
    statCard('Blocked in 24h', String(data.stats.total)),
    statCard('Top attack type', top),
    statCard('Shields active', `${active} / 6`),
  );
}

function renderHourly(container, buckets) {
  container.replaceChildren();

  const W = 720;
  const H = 260;
  const pad = { l: 40, r: 16, t: 16, b: 32 };
  const innerW = W - pad.l - pad.r;
  const innerH = H - pad.t - pad.b;
  const max = Math.max(1, ...buckets.map((b) => b.count));
  const stepX = buckets.length > 1 ? innerW / (buckets.length - 1) : innerW;

  const svg = svgEl('svg', {
    viewBox: `0 0 ${W} ${H}`,
    class: 'chart',
    role: 'img',
    'aria-label': 'Blocked attacks per hour over the last 24 hours',
  });

  const ticks = max <= 3 ? [0, max] : [0, Math.round(max / 2), max];
  for (const value of ticks) {
    const y = pad.t + innerH - (value / max) * innerH;
    svg.append(svgEl('line', { x1: pad.l, x2: W - pad.r, y1: y, y2: y, class: 'grid-line' }));
    svg.append(svgEl('text', { x: pad.l - 8, y: y + 4, 'text-anchor': 'end' }, String(value)));
  }

  const points = buckets.map((bucket, i) => [
    pad.l + i * stepX,
    pad.t + innerH - (bucket.count / max) * innerH,
  ]);

  const line = points.map((p, i) => `${i === 0 ? 'M' : 'L'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
  const area = `${line} L${pad.l + innerW},${pad.t + innerH} L${pad.l},${pad.t + innerH} Z`;

  svg.append(svgEl('path', { d: area, class: 'area' }));
  svg.append(svgEl('path', { d: line, class: 'line' }));

  buckets.forEach((bucket, i) => {
    if (i % 6 !== 0 && i !== buckets.length - 1) return;
    const hour = new Date(bucket.start).getHours().toString().padStart(2, '0');
    svg.append(svgEl('text', { x: pad.l + i * stepX, y: H - 10, 'text-anchor': 'middle' }, `${hour}:00`));
  });

  container.append(svg);
}

function renderBars(container, byShield) {
  container.replaceChildren();

  const total = Object.values(byShield).reduce((sum, count) => sum + count, 0);
  if (!total) {
    container.append(el('p', 'empty', 'No blocked attacks in the last 24 hours.'));
    return;
  }

  for (const n of [1, 2, 3, 4, 5, 6]) {
    const count = byShield[n] || 0;
    const row = el('div', 'bar-row');
    const track = el('div', 'bar-track');
    const bar = el('div', 'bar');
    bar.style.width = `${Math.round((count / total) * 100)}%`;
    track.append(bar);
    row.append(el('span', 'bar-label', `${n} — ${NAMES[n]}`), track, el('span', 'bar-value', String(count)));
    container.append(row);
  }
}

async function load() {
  const data = await getJSON('/api/state');
  renderSummary(data);
  renderHourly(document.getElementById('hourly-chart'), data.stats.buckets);
  renderBars(document.getElementById('shield-bars'), data.stats.byShield);
}

document.getElementById('refresh').addEventListener('click', load);
load();
