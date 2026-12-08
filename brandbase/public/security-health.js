import { el, getJSON } from '/common.js';

const LABELS = { ok: 'Healthy', warn: 'Review', off: 'Disabled' };

function statusPill(status) {
  const cls = status === 'ok' ? 'on' : status === 'off' ? 'off' : 'warn';
  return el('em', `pill ${cls}`, LABELS[status] || status);
}

function row(title, detail, status) {
  const wrap = el('div', 'setting-row');
  const body = el('div');
  body.append(el('strong', '', title), el('small', '', detail));
  wrap.append(body, statusPill(status));
  return wrap;
}

function render(data) {
  document.getElementById('score-value').textContent = `${data.score}%`;
  document.getElementById('score-label').textContent =
    `${data.ok} of ${data.total} checks passing · ${data.blocked24h} attacks blocked in the last 24h`;

  const modules = document.getElementById('module-list');
  modules.replaceChildren();
  for (const module of data.modules) {
    modules.append(row(`${module.id} — ${module.name}`, module.status === 'ok'
      ? 'Installed and enforcing.'
      : 'Installed but switched off in Shield Settings.', module.status));
  }

  const checks = document.getElementById('check-list');
  checks.replaceChildren();
  for (const check of data.checks) checks.append(row(check.name, check.detail, check.status));

  const list = document.getElementById('recommendations');
  list.replaceChildren();
  if (!data.recommendations.length) {
    list.append(el('li', 'empty', 'All checks are passing. Keep the shields enabled and review the event log regularly.'));
  } else {
    for (const item of data.recommendations) list.append(el('li', '', item));
  }
}

async function load() {
  render(await getJSON('/api/health'));
}

document.getElementById('refresh').addEventListener('click', load);
load();
