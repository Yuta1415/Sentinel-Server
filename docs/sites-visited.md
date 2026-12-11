# Sites visited (optional)

Shows, per device, which site names were looked up most often. The data comes from **AdGuard Home**, a DNS
server you run yourself. Sentinel only reads its query log when you open the page; it stores nothing.

## What it can and cannot show

- It shows **site names** (for example `video.example`), how often each was looked up, and when last.
- It cannot show pages, searches, messages, passwords or anything inside HTTPS.
- Apps look up names in the background (updates, ads, telemetry), so counts are lookups, not visits.
- Devices are matched to your inventory by their latest scanned IP address. If a device's IP changed since the
  last scan, run a scan first.

**Be open about it.** Tell the people in your home that the network's DNS lookups are logged. For adults,
logging their activity without telling them may be illegal where you live.

## Why some devices may be missing

A device only appears if it actually uses AdGuard Home for DNS. It does not when:

- it has its own DNS set (for example Android "Private DNS", or "Secure DNS" / DNS-over-HTTPS in a browser),
- it uses a VPN or iCloud Private Relay,
- your router still hands out another DNS server.

Sentinel does not, and will not, capture network traffic to get around this.

## Setup

1. **Install AdGuard Home** from its official releases page (github.com/AdguardTeam/AdGuardHome/releases),
   following its "Getting started" guide. Pick the Windows build if you run it on this PC.
2. In AdGuard Home's settings, keep the **query log enabled**. Its retention setting decides how far back the
   page can look.
3. **Point devices at it.** Either set this PC's IP address as the DNS server in your router's DHCP settings
   (all devices), or set it by hand on individual devices. Other devices need inbound DNS (port 53) allowed
   in Windows Firewall; Windows asks the first time AdGuard Home listens. Sentinel never changes your
   firewall or router.
4. Add to `.env` (use the address of AdGuard Home's web interface, and an AdGuard Home login):

   ```
   ADGUARD_URL=http://127.0.0.1:3000
   ADGUARD_USERNAME=your-adguard-user
   ADGUARD_PASSWORD=your-adguard-password
   ```

   `ADGUARD_URL` must be a private IPv4 address (no host names, no path). The password stays on the server:
   it is never sent to the browser or written to logs.
5. Restart Sentinel (`stop.ps1`, `start.ps1`). **Sites visited** appears in the menu.

## Important: DNS must be always on

When your router sends every device to this PC for DNS, **the whole household loses internet while this PC is
asleep or off.** Safer options:

- run AdGuard Home on an always-on device instead, and set `ADGUARD_URL` to that device's private IP, or
- set this PC as DNS only on the devices you want included, or
- if your router allows a second DNS server, add one; lookups that go there are not logged.

## Demo mode

With `SENTINEL_MOCK=1` the page shows a synthetic log for the demo devices (only `.example` names) and never
contacts AdGuard Home.
