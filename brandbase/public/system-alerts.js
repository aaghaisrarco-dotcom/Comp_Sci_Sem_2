import { el, getJSON, timeAgo } from '/common.js';

const feed = document.getElementById('alert-feed');
const count = document.getElementById('alert-count');
const live = document.getElementById('live-state');
const filter = document.getElementById('severity-filter');

let alerts = [];

function alertRow(alert) {
  const item = el('li', `alert ${alert.severity}`);

  const body = el('div', 'alert-body');
  const meta = el('div', 'alert-meta');
  meta.append(
    el('span', '', timeAgo(alert.time)),
    el('span', 'mono', alert.ip),
    el('span', 'mono', alert.path),
  );
  body.append(
    el('span', 'alert-title', alert.title),
    el('span', 'alert-detail', alert.detail || 'No further detail recorded.'),
    meta,
  );

  item.append(el('span', `severity ${alert.severity}`, alert.severity), body);
  return item;
}

function render() {
  const severity = filter.value;
  const rows = severity === 'all' ? alerts : alerts.filter((alert) => alert.severity === severity);

  feed.replaceChildren();

  if (!rows.length) {
    feed.append(el('li', 'empty', alerts.length ? 'No alerts at this severity.' : 'No security alerts yet.'));
  } else {
    for (const alert of rows) feed.append(alertRow(alert));
  }

  const critical = alerts.filter((alert) => alert.severity === 'critical').length;
  count.textContent = `${rows.length} of ${alerts.length} alerts shown · ${critical} critical · newest first.`;
}

async function load() {
  try {
    const data = await getJSON('/api/alerts?limit=100');
    alerts = data.alerts;
    live.textContent = `Live · updated ${new Date().toLocaleTimeString()}`;
    render();
  } catch {
    live.textContent = 'Could not reach the alert service. Retrying…';
  }
}

filter.addEventListener('change', render);
document.getElementById('refresh').addEventListener('click', load);
load();
setInterval(load, 5000);
