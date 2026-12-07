# UniFi access recovery test evidence

This change addresses repeated automatic block attempts and devices that stay denied after approval or unblock. The tests use synthetic MAC addresses and a stateful UniFi Network Legacy API simulator. The simulator returns the controller's HTTP response envelopes and maintains separate global and WLAN blocklists. It does not contact a real network.

## What was verified

| Risk | Test and observed result |
| --- | --- |
| UniFi returns HTTP 200 and rejects a WLAN mutation | Netwatch shows an unconfirmed result, keeps the confirmed global block, and issues no global unblock or compensating block. |
| Successful retry leaves a WLAN denial in place | The browser retries through authenticated FastAPI routes. The simulator confirms that the global block and the target MAC's WLAN entry are both gone. The device stays approved and leaves the Blocked filter. |
| Shared controller rules change | Readback shows that another MAC remains on the WLAN deny list and a manually configured controller allow-list remains unchanged. Simultaneous requests keep both MAC changes. |
| A controller lookup omits the client, or a write is acknowledged without applying | Netwatch keeps its last confirmed state and reports the change as unverified. |
| A failing controller receives repeated association events | Three automatic evaluations issue one block request. A failed Home Assistant-style unblock leaves an unapproved device unapproved. |
| Wrong-network enforcement disconnects an approved device from all networks | The automatic action edits only the offending WLAN. It issues no global MAC block. |
| Synchronization undoes a controller-side unblock | Sync observes the controller's clear state and never sends a block command to replay the previous SQLite flag. |
| Upgrade loses approvals or profile data | The migration was run twice against both the legacy schema and the schema left by the earlier reverted change. Device names and allowed SSIDs survive, ambiguous legacy blocked rows require review, and stale flags from the reverted change are ignored. |
| Existing web workflows regress | Chromium rechecks authentication, device review, policy editing, activity, snapshot export, and invalid-restore handling. |

Local verification passed 37 Python tests and five Chromium scenarios. The frontend CI runs Python and Chromium against the installed wheel. The container CI builds the runtime image, starts it with an isolated database, verifies readiness and setup, and checks that the Angular entry point is installed.

## Screenshots

1. [Mobile before recovery. Confirmed UniFi block and device approval are separate.](01-before-blocked-mobile.png)
2. [Mobile confirmation. Unblock explains the controller changes.](02-unblock-confirmation-mobile.png)
3. [Mobile rejected mutation. Netwatch keeps the block visible and offers a retry.](03-controller-rejection-mobile.png)
4. [Desktop after retry. UniFi verification is reported and approval is retained.](04-verified-recovery-desktop.png)
5. [Desktop network access. The device's existing permitted network is retained.](05-preserved-network-access-desktop.png)

## Deployment scope

The SQLite upgrade adds columns and converts legacy block statuses in place. Startup sync reads controller state and does not push legacy blocks. Existing device routes, authentication, Home Assistant command topics, discovery IDs, and count topics remain available. Keep a pre-upgrade SQLite snapshot and the previous image available together if rollback is needed, because the old release represents blocking and approval in one field.

Before enabling enforcement in the deployed instance, verify recovery on a single noncritical device using its live UniFi console. The live controller, firmware-specific behavior, and Home Assistant ingress were outside this test run. For the target MAC, broad recovery may clear legacy deny entries on permitted WLANs because UniFi does not record who added each entry. Netwatch's explicitly configured denials are kept until access is explicitly granted.
