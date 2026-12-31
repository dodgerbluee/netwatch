# Netwatch — Home Assistant add-on

This directory contains the manifest + glue that wraps the upstream
`netwatch` Docker image as a HA add-on.

## Installing as an add-on

Home Assistant pulls the image whose tag equals `version` in `config.yaml`. No image was released
as 0.1.0, so installing fails until `version` names a released one. Until then, run Netwatch with
Docker as the main README shows.

1. In Home Assistant: **Settings → Add-ons → Add-on Store → ⋮ → Repositories**.
2. Add: `https://github.com/dodgerbluee/netwatch`
3. Install **Netwatch** from the new repository entry.
4. **Start** the add-on and open `http://<your Home Assistant address>:8099`.
5. Create the first administrator, then set up UniFi under **Settings → Integrations**.

The add-on keeps its database in its own data folder, which Home Assistant includes in backups.

## If no administrator can sign in

Set a new password from a terminal on the Home Assistant host. The *Advanced SSH & Web Terminal*
add-on can do this with its protection mode off.

```bash
docker ps --format '{{.Names}}' | grep netwatch
docker exec -it NAME_FROM_ABOVE netwatch reset-password YOUR_USERNAME
```

If you built the image from this folder, the database is in `/share/netwatch` instead of the
add-on's own data folder. The command finds it there by itself.

## Notes

- Netwatch is set up in its own web UI. The options on the add-on's configuration tab are not
  read by the published image.
- Leave enforcement off until you've reviewed the device list, or devices that are online now
  may get blocked.
- The official Mosquitto add-on answers at `core-mosquitto`, port 1883.
