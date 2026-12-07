# Angular frontend test evidence

Browser checks ran on December 7, 2026 against an installed Netwatch wheel, using headless Chromium and a temporary SQLite database populated with synthetic devices.

| Check | Result |
| --- | --- |
| Angular production build | Passed. Initial JavaScript and CSS total 193.54 kB uncompressed and 54.47 kB estimated transfer size. |
| Installed wheel asset inspection | Passed. FastAPI's package contains the Angular entry point, hashed JavaScript and CSS, theme assets, and server-rendered settings and authentication templates. |
| Desktop inventory and activity | Passed. Owner and search filters survive reload and sign-in, a keyboard-opened device deep link leads to sightings, and MQTT filters preserve their URL state. |
| Mobile device review | Passed at 390 × 844. No horizontal page overflow, dark mode persists into Settings, and approval retains the current SSID even when it has no policy. A keyboard dismissal cancels the block confirmation. |
| Snapshot controls | Passed. A wrong restore confirmation is rejected and displayed in the dialog. Export yields a SQLite download. |
| Policy editing | Passed. An SSID containing spaces and a slash saves and reloads with its new values. |
| Session and roles | Passed. Expired sessions offer sign-in, standard users cannot see user administration, and wired devices appear on Networks. |
| Existing Python tests | 29 passed. |

[Desktop inventory in light mode](desktop-light.png) · [Mobile inventory in dark mode](mobile-dark.png)

Run the same checks from the repository root with Node.js 24 and the project's Python environment active.

```bash
npm ci --prefix frontend
npm run build --prefix frontend
(cd frontend && npx playwright install chromium)
npm run test:e2e --prefix frontend
pytest --no-cov -q
```

The repository-wide Python lint and type-check failures also reproduce on the previous main commit, `6785f26`. The new API module and browser fixture pass Ruff. The new API module passes mypy.

Live UniFi, OPNsense, MQTT, OIDC, and Home Assistant ingress were outside this test run.
