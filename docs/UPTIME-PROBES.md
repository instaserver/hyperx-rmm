# Uptime probes and metric history

## Uptime probes

**Monitoring → Uptime probes** lists checks that the HyperX RMM server itself runs. They need no agent, so they also
cover printers, switches, websites and appliances.

| Type | What it checks | A failure is |
| --- | --- | --- |
| Website (HTTP/HTTPS) | A `GET` of the URL. The status code must be in the accepted list (default `200-399`; redirects are not followed). Optionally a text must appear in the first MiB of the answer. For `https://` the certificate is checked too. | no answer, another status code, the text missing, or (with *Require a trusted certificate*) an untrusted or wrong-name certificate |
| TCP port | Opens a connection to the host and port. | no connection |
| Ping | Three ICMP echo requests (no `ping` program needed). | no reply at all; a lost reply is a warning |
| Certificate | The certificate a TLS service presents on a port (LDAPS 636, SMTPS 465, RDP gateways, appliances…). | an expired certificate, or an untrusted one when *Require a trusted certificate* is on |
| DNS name | Looks the host name up with this server's resolver (A and AAAA records). Optionally it must resolve to the addresses in *Must resolve to*. | the name does not exist, the resolver does not answer within the timeout, or an expected address is missing |

Every type except Certificate can also warn on a slow answer (*Slow answer after (ms)*).

**Certificates.** A certificate that expires within the warning days raises a warning, within the critical days a
critical incident. The defaults come from **Settings → Warnings & thresholds** (*A certificate expires within*) when
that setting is installed, otherwise 30 and 7 days. A probe can set its own days. Certificates found in Nginx Proxy
Manager and the extra endpoints of the compliance page are still listed on **Patching → Patch compliance**;
use a probe when you want a separate schedule, a trust check or its own thresholds.

**Incidents and notifications.** Sentinel runs every probe that is due, about every 30 seconds. A result has to be
seen twice in a row before an incident opens or resolves, so one lost packet does not page anybody. A failing probe is
checked on every run until its incident is confirmed or resolved, whatever its interval. Incidents appear on
**Sentinel health** and are sent through **Administration → Notifications** like every other Sentinel incident, with
the probe's severity (critical or warning). Deleting or pausing a probe closes its open incident without a
notification. Probes only connect and read; HyperX RMM never acts on a failure by itself.

**Uptime.** The page shows the share of checks that answered as expected over 24 hours, 7, 30 and 90 days, and one bar
per day for the last 30 days. A slow answer or a certificate that expires soon still counts as up.

**Who can change them.** Administrators add, edit, test and delete probes. Read-only users see the page without the
controls. *Test now* runs the probe once from the server and shows the result without saving it.

The list is saved in `/etc/hyperx-rmm/probes.json` (root-owned, world-readable, no secrets). Its format is described
at the top of `src/common/hxprobes.py`. Up to 100 probes; timeouts are at most 15 seconds.

## Metric history

Performance history, the device charts and probe uptime keep every sample (1-minute resolution) for a while, then fold
the samples into hourly averages, and those into daily averages. Each hour and day keeps its average, peak, low and
sample count. Charts use the finest data that still covers the range: up to 30 days from the samples, 90 days and
1 year from the hourly averages, 5 years from the daily ones. Days and hours are UTC.

**Settings → Metric history** sets how long each level is kept:

| Setting | Default | Allowed |
| --- | --- | --- |
| Every sample | 31 days | 7 to 90 days |
| Hourly averages | 400 days | 31 to 1100 days |
| Daily averages | 1830 days (5 years) | 90 to 3700 days |

The values are saved in `/etc/hyperx-rmm/history.json` and apply from the collectors' next run. After an upgrade the
collectors fold the existing 31 days of samples a week at a time, so long ranges fill in within a few minutes. Raw
samples are only removed once they are folded.
