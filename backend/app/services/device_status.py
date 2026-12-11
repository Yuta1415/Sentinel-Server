"""Device status from observation history. Never "offline": not being seen in a scan does not prove
a device is off (phones sleep, firewalls drop probes, scans run without admin rights).

Thresholds (based on Device.last_seen, the time of the device's latest observation):
- Seen now:              last seen 15 minutes ago or less
- Seen recently:         last seen within the past 24 hours
- Not seen for a while:  last seen more than 24 hours ago
"""

from datetime import datetime, timedelta
from enum import Enum

from app.database.engine import utcnow

SEEN_NOW_WINDOW = timedelta(minutes=15)
SEEN_RECENTLY_WINDOW = timedelta(hours=24)


class DeviceStatus(str, Enum):
    seen_now = "Seen now"
    seen_recently = "Seen recently"
    not_seen_for_a_while = "Not seen for a while"


def device_status(last_seen: datetime, now: datetime | None = None) -> DeviceStatus:
    age = (now or utcnow()) - last_seen
    if age <= SEEN_NOW_WINDOW:
        return DeviceStatus.seen_now
    if age <= SEEN_RECENTLY_WINDOW:
        return DeviceStatus.seen_recently
    return DeviceStatus.not_seen_for_a_while
