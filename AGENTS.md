# Comp_Sci_Sem_2 — Base44 dev notes

The repository is mostly a Python/C++/Java teaching curriculum with no build step.
The runnable app lives in `brandbase/`:

- `brandbase/server.js` — dependency-free Node HTTP server (no `npm install` needed).
- `brandbase/SixShieldProtection.js` — the six-shield header module consumed by the server.
- `brandbase/public/` — the status page (`index.html`, `styles.css`).

## Run

```bash
docker compose -f docker-compose.base44.yml up -d
```

The app is served on host port 3000 and runs under `node --watch`, so edits to
`brandbase/` apply without a rebuild.

## Verify

```bash
curl -sI http://localhost:3000/ | grep -iE "content-security|x-frame|x-content-type|referrer|strict-transport|x-xss"
curl -s "http://localhost:3000/?q=%3Cscript%3Ealert(1)%3C/script%3E" -o /dev/null -w "%{http_code}\n"   # 403
curl -s "http://localhost:3000/?id=1%27%20or%20%271%27%3D%271" -o /dev/null -w "%{http_code}\n"          # 403
curl -s -A sqlmap http://localhost:3000/ -o /dev/null -w "%{http_code}\n"                                # 403
```

`/` returning 200 is the health check used by compose.
