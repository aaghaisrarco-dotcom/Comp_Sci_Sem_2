import { getJSON } from '/common.js';

const form = document.getElementById('settings-form');
const status = document.getElementById('save-status');

const shieldIds = [1, 2, 3, 4, 5, 6];

function fill(settings) {
  for (const n of shieldIds) {
    document.getElementById(`shield-${n}`).checked = Boolean(settings.shields[n]);
  }
  document.getElementById('rate-limit').value = settings.thresholds.rateLimitPerMin;
  document.getElementById('max-body').value = settings.thresholds.maxBodyKB;
}

async function load() {
  fill(await getJSON('/api/settings'));
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();

  const payload = {
    shields: {},
    thresholds: {
      rateLimitPerMin: Number(document.getElementById('rate-limit').value),
      maxBodyKB: Number(document.getElementById('max-body').value),
    },
  };
  for (const n of shieldIds) payload.shields[n] = document.getElementById(`shield-${n}`).checked;

  status.textContent = 'Saving…';

  try {
    const res = await fetch('/api/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    fill(await res.json());
    status.textContent = 'Settings saved.';
  } catch {
    status.textContent = 'Could not save settings.';
  }
});

load();
