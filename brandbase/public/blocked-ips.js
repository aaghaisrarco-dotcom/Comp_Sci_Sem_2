import { el, getJSON } from '/common.js';

const tbody = document.getElementById('ip-rows');
const count = document.getElementById('ip-count');
const form = document.getElementById('block-form');
const status = document.getElementById('form-status');

function render(blocked) {
  tbody.replaceChildren();

  if (!blocked.length) {
    const tr = el('tr');
    const td = el('td', 'empty', 'No addresses are blocked yet.');
    td.colSpan = 4;
    tr.append(td);
    tbody.append(tr);
  } else {
    for (const entry of blocked) {
      const tr = el('tr');
      const action = el('td');
      const button = el('button', 'btn danger small', 'Remove');
      button.type = 'button';
      button.dataset.ip = entry.ip;
      action.append(button);

      tr.append(
        el('td', 'mono', entry.ip),
        el('td', '', entry.reason),
        el('td', '', new Date(entry.time).toLocaleString()),
        action,
      );
      tbody.append(tr);
    }
  }

  count.textContent = `${blocked.length} address${blocked.length === 1 ? '' : 'es'} blocked. Blacklisted clients are refused by Shield 5.`;
}

async function load() {
  const data = await getJSON('/api/blocked-ips');
  render(data.blocked);
}

tbody.addEventListener('click', async (event) => {
  const button = event.target.closest('button[data-ip]');
  if (!button) return;

  const ip = button.dataset.ip;
  button.disabled = true;
  status.textContent = `Removing ${ip}…`;

  try {
    const res = await fetch(`/api/blocked-ips?ip=${encodeURIComponent(ip)}`, { method: 'DELETE' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    render(data.blocked);
    status.textContent = `${ip} removed from the blacklist.`;
  } catch (error) {
    status.textContent = error.message;
    button.disabled = false;
  }
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();

  const ip = document.getElementById('ip-input').value.trim();
  const reason = document.getElementById('reason-input').value.trim();
  status.textContent = 'Adding…';

  try {
    const res = await fetch('/api/blocked-ips', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, reason }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    render(data.blocked);
    form.reset();
    status.textContent = `${data.entry.ip} added to the blacklist.`;
  } catch (error) {
    status.textContent = error.message;
  }
});

document.getElementById('refresh').addEventListener('click', load);
load();
