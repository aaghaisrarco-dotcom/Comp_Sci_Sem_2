import { el, timeAgo, getJSON } from '/common.js';

const NAMES = {
  1: 'XSS Protection',
  2: 'Virus / Malicious File Block',
  3: 'SQL Injection Block',
  4: 'Fake Login Block',
  5: 'Spam & Bot Block',
  6: 'Secure Headers',
};

async function load() {
  const data = await getJSON('/api/state');

  const grid = document.getElementById('shield-grid');
  grid.replaceChildren();

  for (const n of [1, 2, 3, 4, 5, 6]) {
    const on = Boolean(data.settings.shields[n]);
    const card = el('article', 'card shield-card');
    const top = el('div', 'shield-card-top');
    top.append(el('span', 'num', String(n)), el('span', on ? 'pill on' : 'pill off', on ? 'Active' : 'Off'));
    card.append(top, el('h3', 'shield-name', NAMES[n]), el('p', 'shield-count', `${data.stats.byShield[n] || 0} blocked in 24h`));
    grid.append(card);
  }

  const list = document.getElementById('recent-events');
  list.replaceChildren();

  if (!data.events.length) {
    list.append(el('li', 'empty', 'No blocked events yet. Attacks will appear here as they are stopped.'));
    return;
  }

  for (const event of data.events.slice(0, 8)) {
    const row = el('li', 'event-row');
    row.append(
      el('span', 'event-time', timeAgo(event.time)),
      el('span', 'pill shield-pill', `Shield ${event.shield}`),
      el('span', 'event-path', event.path),
      el('span', 'event-ip', event.ip),
    );
    list.append(row);
  }
}

document.getElementById('refresh').addEventListener('click', load);
load();
setInterval(load, 20000);
