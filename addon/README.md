# Netwatch — Home Assistant add-on

This directory contains the manifest + glue that wraps the upstream
`netwatch` Docker image as a HA add-on.

## Installing as an add-on

1. In Home Assistant: **Settings → Add-ons → Add-on Store → ⋮ → Repositories**.
2. Add: `https://github.com/dodgerbluee/netwatch`
3. Install **Netwatch** from the new repository entry.
4. **Start** the add-on and open `http://<your Home Assistant address>:8099`.
5. Create the first administrator, then set up UniFi under **Settings → Integrations**.

The add-on keeps its database in its own data folder, which Home Assistant includes in backups.

## Notes

- Netwatch is set up in its own web UI. The options on the add-on's configuration tab are not
  read by the published image.
- Leave enforcement off until you've reviewed the device list, or devices that are online now
  may get blocked.
- The official Mosquitto add-on answers at `core-mosquitto`, port 1883.
