import { el, getJSON, timeAgo } from '/common.js';

const tbody = document.getElementById('activity-rows');
const note = document.getElementById('activity-note');
const statsBox = document.getElementById('activity-stats');

function deviceLabel(userAgent) {
  const ua = String(userAgent || '');
  if (/curl|wget|python|node|go-http/i.test(ua)) return 'Script';
  if (/ipad|tablet/i.test(ua)) return 'Tablet';
  if (/mobile|android|iphone/i.test(ua)) return 'Mobile';
  if (/mozilla|chrome|safari|firefox|edg/i.test(ua)) return 'Desktop';
  return 'Unknown';
}

function statCard(label, value) {
  const card = el('article', 'card');
  card.append(el('span', 'stat-value', value), el('span', 'stat-label', label));
  return card;
}

function render(data) {
  statsBox.replaceChildren(
    statCard('Sessions in 24h', String(data.sessions24h)),
    statCard('Unique clients', String(data.uniqueClients)),
    statCard('Flagged clients', String(data.flagged.length)),
  );

  tbody.replaceChildren();

  if (!data.entries.length) {
    const tr = el('tr');
    const td = el('td', 'empty', 'No access sessions recorded yet.');
    td.colSpan = 5;
    tr.append(td);
    tbody.append(tr);
  } else {
    for (const entry of data.entries) {
      const tr = el('tr');
      const access = el('td');
      access.append(entry.repeated
        ? el('span', 'pill warn', 'Repeated access')
        : el('span', 'pill on', 'Granted'));

      tr.append(
        el('td', '', `${new Date(entry.time).toLocaleTimeString()} · ${timeAgo(entry.time)}`),
        el('td', 'mono', entry.page),
        el('td', 'mono', entry.ip),
        el('td', '', deviceLabel(entry.userAgent)),
        access,
      );
      tbody.append(tr);
    }
  }

  note.textContent = data.flagged.length
    ? `Repeated access from ${data.flagged.join(', ')} in the last hour — review these clients.`
    : 'No client exceeded 25 sessions in the last hour.';
}

async function load() {
  render(await getJSON('/api/activity?limit=100'));
}

document.getElementById('refresh').addEventListener('click', load);
load();
setInterval(load, 15000);
