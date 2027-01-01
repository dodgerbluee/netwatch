# netwatch

Netwatch watches the devices on your UniFi Wi-Fi, tells you about new ones, and can block the ones that do not belong.

![The device list with four devices and their access status](docs/screenshot.png)

## What it does

It answers two questions:

1. **Has anyone connected a device I haven't seen before?**
2. **Is any known device on a Wi-Fi network it shouldn't be on?**

It suits homes with several networks (adults, kids, IoT, cameras, guests). A strict network
only allows devices you approved. With enforcement on, everything else is blocked until you
approve it from the web UI or a phone notification.

### Features

- **Real-time monitoring** — WebSocket connection to UniFi OS for instant
  connect/disconnect/roam events
- **Per-SSID policy engine** — define which device kinds and owners are
  allowed on each SSID, with optional auto-block for unknown devices
- **Automatic enforcement** — block unauthorized devices at the UniFi
  controller and restrict approved devices to their allowed SSIDs
- **Home Assistant integration** — MQTT auto-discovery publishes sensors,
  alerts, and per-device unblock buttons with no YAML required on the HA side
- **Web UI** — Angular device inventory, networks, policies, and activity,
  with responsive layouts and system, light, and dark appearances
- **Remembered devices** — mark the devices you recognize, then hide them (or
  show only them) on the Devices and Networks pages. This never affects policy.
- **Accounts** — username and password, with optional single sign-on through any
  OpenID Connect provider. Administrators manage people, sign-in, logs, and backups
- **Limited history** — sightings are kept for 90 days and actions for one year.
  Older ones are deleted once a day; devices and policies stay
- **Backups** — export a consistent SQLite snapshot, or import one to move to
  another machine
- **Supervised tasks** — background tasks (UniFi listener, MQTT bridge,
  OPNsense poller) restart with exponential backoff; the web UI stays up
  even if the UniFi controller is unreachable
- **HA add-on** — installable as a Home Assistant add-on

### How it works

```
                    UniFi WebSocket   (real-time events)
                            │
                            ▼
       ┌─────────────────────────────────────────────┐
       │              netwatch service               │
       │                                             │
       │   normalizer  ───►  policy engine           │
       │       │                  │                  │
       │       │              UniFi API   ◄────── block / unblock
       │       │                  │                  │
       │       ▼                  ▼                  │
       │   SQLite (devices / sightings / actions)    │
       │       │                  │                  │
       │       │                  ▼                  │
       │       │            MQTT publisher  ────► Home Assistant
       │       │                  │                  │       (discovery)
       │       ▼                  ▼                  │
       │   web UI (Angular)    HA action callbacks      │
       └─────────────────────────────────────────────┘
```

The service connects to the UniFi controller's WebSocket for real-time
client connect/disconnect/roam events. Each event is normalized, recorded
as a sighting in the database, and fed to the policy engine. The engine
checks the device against the SSID's policy rules and decides whether to
allow, notify, or block (via UniFi's REST API). All decisions are published
to MQTT so Home Assistant can trigger notifications and expose actionable
buttons.

A periodic reconciler polls UniFi every 60 seconds. It picks up devices whose
connect events were missed (and applies policy to them), marks missing Wi-Fi
clients offline, and refreshes which devices UniFi reports as blocked.

## Install

```yaml
services:
  netwatch:
    image: ghcr.io/dodgerbluee/netwatch:latest
    container_name: netwatch
    restart: unless-stopped
    ports:
      - "8099:8099"
    volumes:
      - netwatch-data:/data

volumes:
  netwatch-data:
```

```bash
docker compose up -d
```

For Home Assistant, see [`addon/README.md`](addon/README.md).

The container starts as root only to take over its files in `/data` from earlier versions, then runs
as the `netwatch` user (10001). It takes over the folder itself, its database, its key and its
`backups` folder, by name. Anything else you keep there stays as it is. When something cannot be
taken over, the log says what, and Netwatch keeps running as root. These optional environment variables apply at start:

| Variable | Default | Purpose |
|---|---|---|
| `NETWATCH_LOG_LEVEL` | `INFO` | Log verbosity |
| `NETWATCH_HTTP_HOST` | `0.0.0.0` | Bind address |
| `NETWATCH_HTTP_PORT` | `8099` | Web UI port |
| `NETWATCH_DATA_DIR` | `/data` | SQLite database location |

Because it no longer runs as root, a `NETWATCH_HTTP_PORT` below 1024 may be refused on some hosts.
Keep 8099 inside the container and map the port you want, for example `"80:8099"`.

With `cap_drop: ALL`, also set `user: "10001:10001"`. A new volume then works as it is, and a folder
of your own has to belong to 10001. Without that `user`, Netwatch keeps running as root without any
privileges, which works only while the data belongs to root.

## First run

1. Open `http://localhost:8099` and create the first administrator.
2. In **Settings → Integrations**, set up UniFi, and MQTT if you use Home Assistant.
3. In **Policies**, add a policy for each network you want to check.
4. In **Devices**, approve the devices you recognize. Netwatch only observes for its first 120 seconds.
5. When the list looks right, turn on **Settings → Protection → Enforcement**.

Behind an HTTPS proxy, set the address people use in **Admin → Sign-in → Sessions**, and turn on
the HTTPS option there. Also add the proxy's own address under **Trusted proxies**, such as
`172.18.0.2` or `172.18.0.0/16`. With several proxies in a row, add each of them. Only these, and a
proxy on the same machine, are believed when they say in `X-Forwarded-For` who is signing in.
Everything works without it, but then everyone behind the proxy shares one limit for wrong
passwords, and the log names the address to add (`auth.proxy.not_trusted`).

Single sign-on providers are on the same page, as many as you like. They all use the same callback
address. People connect their own account in **Settings → Account**, to several providers if they
want; a matching name or email never connects one by itself.

When someone uses single sign-on for the first time and their username already exists, Netwatch asks
for that account's password once and connects the two. After that, single sign-on is enough. An
account that is disabled, has no password, or is connected to someone else at that provider needs
an administrator first.

An administrator can disconnect someone from a provider in **Admin → Users**. That signs them out
everywhere, and they sign in with their password or another provider until they connect again. The
account needs a password first.

Removing a provider deletes everyone's connection to it. Accounts, passwords and connections to
other providers stay, and adding the same provider again connects nobody. Netwatch asks first, and
says how many people have no other way to sign in, so you can set a password for them. To pause a
provider, turn it off instead. Giving a provider a new address also deletes its connections.

People sign in again after at most 7 days, or after 12 hours without use. You can make both
shorter, not longer. Settings from earlier versions that allowed more come down to these limits at
the upgrade. Cookies never work inside a page of another site. An embedded Home Assistant panel on
the same address, whatever its port, is not another site.

Some old browsers send only `Origin` on plain HTTP, and a proxy can make that differ for honest
people. Netwatch then logs `auth.origin.mismatch` and goes on, because refusing would lock them out
of signing in. Everything after signing in also needs a token that other sites cannot read.

To add someone, use **Admin → Users → Add user**, or **Invite** for a link that works once and
expires after 7 days. It also stops working when the person who made it is no longer an
administrator or gets a new password.

Netwatch asks for your own current password before you add an administrator, make someone one,
invite one, set a new password for someone else, or import a database. It also asks before you add
a single sign-on provider, turn one on, or change its address, client ID, secret or who it makes an
administrator. API clients send it as `current_password`. An administrator without a password
cannot do these.

Only administrators can add, change, or delete policies. Anyone who is
signed in can approve and block single devices.

Older versions let people in when their name or email matched. An account that has no password,
and whose single sign-on provider was removed, can no longer sign in that way. After an
upgrade, those accounts are named in the log and marked **Cannot sign in** in **Admin → Users**.
Set a password for each one there. If no administrator can sign in, do it from the server:

```bash
docker exec -it netwatch netwatch reset-password NAME
```

Someone who only has single sign-on can change their name and picture, and nothing else about their
account, because there is no password to confirm it with. An administrator can set one in **Admin →
Users**. An administrator without a password asks another one, or uses the command above. Single
sign-on keeps working either way.

## Policy engine

Each SSID has a policy row defining:

| Field | Purpose |
|---|---|
| `allow_kinds` | Device kinds permitted (e.g. `iot`, `camera`, `personal`) |
| `allow_owners` | Device owners permitted (e.g. `alex`, `sam`) |
| `auto_block_unknown` | Whether unknown devices get blocked or just flagged |

When a device connects, the engine walks this decision tree:

1. **Flagged** — always notify (block if enforcement is on)
2. **Unapproved** — notify; block if the SSID policy has `auto_block_unknown`
3. **Known, wrong SSID** — notify (the device isn't in its `allowed_ssids`
   and the SSID policy doesn't implicitly match its kind/owner)
4. **Already blocked in UniFi** — keep approval status and observe the existing block
5. **Otherwise** — allow silently

Approved devices can also be restricted to specific SSIDs. A wrong-SSID
event defaults to a warning. If the network has **Block devices on the wrong
network** enabled and enforcement is on, Netwatch denies the MAC on that WLAN.

Device approval and UniFi global block state are shown separately. Use
**Unblock device** or **Restore UniFi access** on a device to reconcile the
target MAC's WLAN deny entries and verify that UniFi cleared its global block.
Entries for other MACs and controller allow-lists are preserved. UniFi does
not record who added a deny entry, so restoring access can remove a manually
added deny for that MAC on a network Netwatch considers permitted. Use
Netwatch's per-network deny control to keep an explicit restriction.

## Home Assistant integration

The service publishes these entities via MQTT auto-discovery:

| Entity | What |
|---|---|
| `sensor.netwatch_status` | `running` / `down` (LWT) |
| `sensor.netwatch_known_count` | Count of approved devices |
| `sensor.netwatch_flagged_count` | Count of watchlisted MACs |
| `sensor.netwatch_unapproved_count` | Count of devices awaiting approval |
| `sensor.netwatch_blocked_count` | Count of currently blocked MACs |
| `sensor.netwatch_last_event` | JSON of the most recent decision |
| `binary_sensor.netwatch_alert` | Flips on when an alert is pending |

For phone notifications, trigger on the MQTT topic `netwatch/event/alert`.
It is published **non-retained** and at most once per device per cooldown
window (one hour), so automations won't replay stale alerts on broker
reconnect or re-fire on every reconnect/roam of the same device. Approving,
flagging, or unblocking a device re-arms its cooldown. The payload carries
`mac`, `name`, `hostname`, `ssid`, `verdict`, `severity`, `reason`, and
`blocked`:

```yaml
triggers:
  - trigger: mqtt
    topic: netwatch/event/alert
actions:
  - action: notify.mobile_app_your_phone
    data:
      title: Network Alert
      message: >-
        {{ trigger.payload_json.name or trigger.payload_json.mac }} joined
        {{ trigger.payload_json.ssid }}
```

Do **not** trigger notifications on `netwatch/last_event` — that topic is
retained state for the `sensor.netwatch_last_event` entity and gets
republished on every decision, including allowed reconnects.

Notifications can include actionable buttons that publish MQTT commands:

```
netwatch/cmd/unblock    {"mac": "aa:bb:cc:11:22:33"}
netwatch/cmd/approve    {"mac": "...", "owner": "jo", "kind": "personal", "allowed_ssids": ["Playroom"]}
netwatch/cmd/flag       {"mac": "..."}
```

## Backup and upgrade

**Admin → Backups** exports the whole database and imports it again. An export contains the
passwords for UniFi, MQTT, and other services in readable form, so that it works on another
machine. Keep it private.

An import waits until everything is saved, then keeps the database it replaces as
`/data/netwatch.db.pre-restore-<time>`. Every import keeps its own copy until you delete it in
**Admin → Backups**.

To upgrade, pull the new image and start it again:

```bash
docker compose pull && docker compose up -d
```

An upgrade needs free space for a copy of the database and 17 MB more. Without it, Netwatch
changes nothing and says how much to free. When an upgrade changes the database, it first saves and
checks a copy in `/data/backups`. Without a good copy the upgrade does not begin. An upgrade that
keeps failing keeps its first copy and its latest one, and one that works keeps the last three.
**These copies stay readable.** One made before
passwords were encrypted holds the passwords for UniFi, MQTT, and other services, and sign-ins
that may still work, as plain text. Once the new version works, delete them in **Admin →
Backups**. To go back to an older version, stop Netwatch, replace `/data/netwatch.db` with that
copy, delete `netwatch.db-wal` and `netwatch.db-shm`, and start the older image. `/data` also
holds `.cookie_secret`, which decrypts the saved passwords. Keep it with the database. If it is
lost, enter those passwords again. If it is empty, Netwatch does not start until you restore it,
or delete it to start over with a new key.

## Development

```bash
python3.12 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check . && mypy src
```

Build the frontend with Node.js 24. Docker builds it automatically.

```bash
npm ci --prefix frontend
npm run build --prefix frontend
netwatch
```

The browser tests start their own server on port 18099 with a made-up UniFi controller and
invented devices. Set `NETWATCH_UI_PORT` to use another port.

```bash
(cd frontend && npx playwright install chromium)
npm run test:e2e --prefix frontend
```

To build an image that shows a version number, pass `--build-arg VERSION=1.2.3`. Without it the
account menu shows `dev`.

### Project layout

| Path | What |
|---|---|
| `src/netwatch/` | Python service (FastAPI + async tasks) |
| `src/netwatch/policy/` | Decision logic (`rules.py`) and side-effect orchestration (`engine.py`) |
| `src/netwatch/unifi/` | UniFi WebSocket listener, REST client, alias sync |
| `src/netwatch/mqtt/` | MQTT publisher, HA auto-discovery payloads, command bus |
| `src/netwatch/web/` | FastAPI routes, JSON endpoints, sign-in pages, static assets |
| `frontend/` | Angular application and browser verification |
| `src/netwatch/auth/` | Local auth, OIDC/SSO, sessions, request checks |
| `src/netwatch/db/` | SQLAlchemy models, migrations, config store, backup |
| `Dockerfile` | Multi-stage build (~150 MB image) |
| `compose.yaml` | Local-dev compose with optional Mosquitto sidecar |
| `addon/` | Home Assistant add-on wrapper |
| `.github/workflows/` | Checks, the dev image, and promotion to latest |
| `tests/` | Policy engine, event normalizer, MQTT discovery, and auth tests |

### Releases

Every push to `main` that passes the checks publishes the `:dev` image. The next number comes from
`VERSION`, or is the next patch once that number has been released. Run **Promote to latest** in
GitHub Actions to release that same image as `:X.Y.Z` and `:latest`. `/healthz` reports the version
that is running.

## Licence

Netwatch is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). You may
use, change, and share it for noncommercial purposes. See [NOTICE](NOTICE).
