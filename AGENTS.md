# Comp_Sci_Sem_2 — Base44 dev notes

The repository is mostly a Python/C++/Java teaching curriculum with no build step.
The runnable app lives in `brandbase/`:

- `brandbase/server.js` — dependency-free Node HTTP server (no `npm install` needed).
- `brandbase/SixShieldProtection.js` — the six-shield header module consumed by the server.
- `brandbase/store.js` — settings, blocked-event log and hourly stats, persisted as JSON.
- `brandbase/public/` — the pages and their browser scripts.

## Pages

| Route | File |
| --- | --- |
| `/` | `public/index.html` |
| `/security-dashboard` | `public/security-dashboard.html` |
| `/event-logs` | `public/event-logs.html` |
| `/shield-settings` | `public/shield-settings.html` |
| `/threat-reports` | `public/threat-reports.html` |

This is a multi-page app: each route is a full document served by the server, not a
client-side route. Browser scripts are external files because the CSP is
`default-src 'self'` (no inline scripts or styles).

## API

- `GET /api/state` — settings, last 50 events, 24-hour stats.
- `GET /api/events?limit=N` — blocked events, newest first.
- `GET /api/settings`, `PUT /api/settings` — shield toggles and thresholds
  (`rateLimitPerMin`, `maxBodyKB`).

Shield toggles and thresholds are enforced by the request firewall in `server.js`.
Every block is recorded by `recordEvent()` and appears on the dashboard, the event
log and the reports.

## Run

```bash
docker compose -f docker-compose.base44.yml up -d
```

The app is served on host port 3000 and runs under `node --watch`, so edits to
`brandbase/` apply without a rebuild. State lives in the `brandbase-data` volume
(`DATA_DIR=/data`), so it survives restarts.

## Verify

```bash
curl -sI http://localhost:3000/ | grep -iE "content-security|x-frame|x-content-type|referrer|strict-transport|x-xss"
curl -s "http://localhost:3000/?q=%3Cscript%3Ealert(1)%3C/script%3E" -o /dev/null -w "%{http_code}\n"   # 403
curl -s "http://localhost:3000/?id=1%27%20or%20%271%27%3D%271" -o /dev/null -w "%{http_code}\n"          # 403
curl -s -A sqlmap http://localhost:3000/ -o /dev/null -w "%{http_code}\n"                                # 403
curl -s http://localhost:3000/api/state | head -c 200                                                    # JSON state
```

`/` returning 200 is the health check used by compose.
