# Devices, scans and events

## Device identity

- A **valid MAC address** is a device's identity. One `devices` row per MAC.
- An **IP address is never an identity**. It is stored on each `observations` row, because a device can get a new IP and two devices can use the same IP at different times.
- **No MAC reported** (for example the scanning PC itself, or a scan without administrator rights): the host is stored as an observation with `device_id = NULL`. It is never merged with any device, not even one that used the same IP before.
- **Randomized (private) MAC** (locally administered bit set, used by modern phones and laptops): treated like any other MAC, as its own `devices` row. The app claims neither that it is the same device as another private MAC nor that it is a different one. Its `new_device` event says so plainly. A randomized MAC is normal and is never flagged as suspicious, and no vendor is shown for it.

## Device status

Status comes from `Device.last_seen`, the time of the device's most recent observation:

| Status | Rule |
|---|---|
| Seen now | last seen 15 minutes ago or less |
| Seen recently | last seen within the past 24 hours |
| Not seen for a while | last seen more than 24 hours ago |

There is no "offline" status. Not being detected in a scan does not prove a device is off: phones sleep, firewalls drop probes, and scans without administrator rights see less.

Thresholds live in `backend/app/services/device_status.py`.

## Events

Each completed scan is compared with the **previous completed scan of the same subnet**.

| Event | When |
|---|---|
| `new_device` | a MAC is seen for the first time ever |
| `ip_changed` | a device was in the previous scan with a different IP |
| `hostname_changed` | a device had a hostname in both scans and they differ (a missing hostname is not a change: the Quick profile skips DNS lookups) |
| `device_returned` | a device seen on this subnet before was absent from the previous scan and is seen again |

The database allows only one event of each type per device per scan, and a scan's results can be recorded only once, so repeated scans never create duplicate events.

## Database

- SQLite file: `data/sentinel.db` (ignored by git)
- Every connection: `foreign_keys=ON`, `busy_timeout=5000` ms, `journal_mode=WAL`
- Each SQLAlchemy transaction is a real SQLite `BEGIN IMMEDIATE` transaction. Recording a scan is all or nothing.
- Timestamps are stored as UTC.
- Schema changes go through Alembic migrations in `backend/migrations/`.
