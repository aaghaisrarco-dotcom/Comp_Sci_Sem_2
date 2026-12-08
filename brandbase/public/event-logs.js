import { el, getJSON } from '/common.js';

const tbody = document.getElementById('event-rows');
const count = document.getElementById('event-count');
const filter = document.getElementById('shield-filter');

let events = [];

function render() {
  const shield = filter.value;
  const rows = shield === 'all' ? events : events.filter((event) => String(event.shield) === shield);

  tbody.replaceChildren();

  if (!rows.length) {
    const tr = el('tr');
    const td = el('td', 'empty', events.length ? 'No events for this shield.' : 'No blocked events recorded yet.');
    td.colSpan = 6;
    tr.append(td);
    tbody.append(tr);
  } else {
    for (const event of rows) {
      const tr = el('tr');
      tr.append(
        el('td', '', new Date(event.time).toLocaleString()),
        el('td', '', `Shield ${event.shield}`),
        el('td', '', event.method),
        el('td', 'mono', event.path),
        el('td', 'mono', event.ip),
        el('td', '', event.detail),
      );
      tbody.append(tr);
    }
  }

  count.textContent = `${rows.length} of ${events.length} events shown, newest first.`;
}

async function load() {
  const data = await getJSON('/api/events?limit=200');
  events = data.events;
  render();
}

filter.addEventListener('change', render);
document.getElementById('refresh').addEventListener('click', load);
load();
setInterval(load, 20000);
