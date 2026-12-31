# Netwatch — Home Assistant add-on

This directory contains the manifest + glue that wraps the upstream
`netwatch` Docker image as a HA add-on.

## Installing as an add-on

1. In Home Assistant: **Settings → Add-ons → Add-on Store → ⋮ → Repositories**.
2. Add: `https://github.com/dodgerbluee/netwatch`
3. Install **Netwatch** from the new repository entry.
4. **Start** the add-on and open `http://<your Home Assistant address>:8099`.
5. Create the first administrator, then set up UniFi under **Settings → Integrations**.

The add-on stores its SQLite DB in `/share/netwatch/netwatch.db` so it
survives add-on updates.

## Notes

- Set `enforcement_enabled: false` until you've reviewed the device list
  in the web UI; otherwise everything currently online may get blocked.
- The default `mqtt.host` is `core-mosquitto`, which resolves inside the
  HA add-on Docker network and points at the official Mosquitto add-on.
