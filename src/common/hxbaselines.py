"""HyperX RMM learned baselines: what is normal for each device, and when a device leaves its normal.

Fixed thresholds ("CPU reaches 90 %") miss a database server that idles at 5 % and suddenly runs at 60 % all night,
and they shout about a build server that is busy every afternoon. Sentinel therefore also learns each device's normal:

  CPU and memory   per device and hour of the day (UTC), from the hourly averages of the last 28 days. A device is
                   unusual when its average of the last 15 minutes is above its normal for that hour by more than the
                   sensitivity allows (3 standard deviations at "normal") AND by at least the rule's points
                   (Settings -> Warnings & thresholds: baseline.cpu, baseline.memory). Being quieter than usual is
                   never an alert.
  Disks            the growth of every filesystem over the last 7 days (least squares over the hourly averages). A
                   disk that keeps growing is reported when it will be full within the forecast.disk_full rule's days.

A device's normal is used only after smart.learn_days days of history (default 7) and with enough samples for the
hour; until then its baseline checks are "learning" (unknown), which never opens or resolves an incident.

Everything is computed from Sentinel's own history database (sentinel-state/history.sqlite3, tables metrics and
metrics_hour, see hxhistory). Baselines and disk growth are learned again at most once an hour and kept in the tables
baselines and growth of the same database, so a Sentinel run only reads them.
"""
import math

WINDOW = 28 * 86400          # history that teaches the normal
GROWTH_WINDOW = 7 * 86400    # history that gives the disk growth
RECENT = 900                 # seconds of raw samples that make "now" (one spike is not unusual)
RELEARN = 3600               # learn again at most this often
SIGMA = {'low': 4.0, 'normal': 3.0, 'high': 2.0}
MIN_SPREAD = 3.0             # percentage points: a device that never moves still gets some room
MIN_GROWTH = 0.05            # points a day: slower than this is "not growing"
METRICS = ('cpu', 'memory')

SCHEMA = '''
CREATE TABLE IF NOT EXISTS baselines(host TEXT, metric TEXT, bucket INTEGER, mean REAL, std REAL, n INTEGER,
  PRIMARY KEY(host, metric, bucket));
CREATE TABLE IF NOT EXISTS baseline_hosts(host TEXT, metric TEXT, first INTEGER, PRIMARY KEY(host, metric));
CREATE TABLE IF NOT EXISTS growth(host TEXT, metric TEXT, per_day REAL, n INTEGER, span REAL, PRIMARY KEY(host, metric));
CREATE TABLE IF NOT EXISTS baseline_meta(key TEXT PRIMARY KEY, value REAL);
'''


def ensure(con):
    import hxhistory
    hxhistory.ensure(con, 'metrics')
    con.executescript(SCHEMA)


def learn(con, now, force=False):
    """Learn every device's normal and disk growth again (at most once an hour unless force). Returns True when it did."""
    ensure(con)
    now = int(now)
    last = con.execute("SELECT value FROM baseline_meta WHERE key='learned'").fetchone()
    if not force and last and 0 <= now - last[0] < RELEARN:
        return False
    hour = now // 3600 * 3600          # the current hour is not complete yet
    con.execute('DELETE FROM baselines')
    con.execute('INSERT INTO baselines SELECT name, metric, (ts/3600)%24, avg(avg), avg(avg*avg), count(*) FROM metrics_hour '
                "WHERE ts>=? AND ts<? AND metric IN ('cpu','memory') AND avg IS NOT NULL GROUP BY name, metric, (ts/3600)%24",
                (hour - WINDOW, hour))
    # std from E[x^2] - E[x]^2 (the second column holds E[x^2] until here)
    if _has_sqrt(con):
        con.execute('UPDATE baselines SET std=sqrt(max(std-mean*mean, 0))')
    else:
        _std_in_python(con)
    con.execute('DELETE FROM baseline_hosts')
    con.execute("INSERT INTO baseline_hosts SELECT name, metric, min(ts) FROM metrics_hour WHERE ts>=? AND ts<? AND metric IN ('cpu','memory') "
                'GROUP BY name, metric', (hour - WINDOW, hour))
    # Disk growth: least squares slope of the hourly averages (x in days before now).
    con.execute('DELETE FROM growth')
    rows = con.execute("SELECT name, metric, count(*), sum(x), sum(avg), sum(x*avg), sum(x*x), max(x)-min(x) FROM "
                       "(SELECT name, metric, avg, (ts-?)/86400.0 AS x FROM metrics_hour WHERE ts>=? AND metric LIKE 'disk:%' AND avg IS NOT NULL) "
                       'GROUP BY name, metric', (now, now - GROWTH_WINDOW)).fetchall()
    for name, metric, n, sx, sy, sxy, sxx, span in rows:
        d = n * sxx - sx * sx
        slope = (n * sxy - sx * sy) / d if n >= 2 and d > 1e-9 else None
        con.execute('INSERT INTO growth VALUES(?,?,?,?,?)', (name, metric, slope, n, span or 0))
    con.execute("INSERT OR REPLACE INTO baseline_meta VALUES('learned', ?)", (now,))
    return True


def _has_sqrt(con):
    try:
        con.execute('SELECT sqrt(4)').fetchone()
        return True
    except Exception:
        return False


def _std_in_python(con):
    for host, metric, bucket, mean, sq in con.execute('SELECT host, metric, bucket, mean, std FROM baselines').fetchall():
        con.execute('UPDATE baselines SET std=? WHERE host=? AND metric=? AND bucket=?', (math.sqrt(max(sq - mean * mean, 0)), host, metric, bucket))


class Baselines:
    """What one Sentinel run needs: the normal for the current hour, the recent averages and the disk growth."""

    def __init__(self, con, now, cfg=None):
        import hxalerts
        self.cfg = cfg or hxalerts.load()
        self.now = now
        ensure(con)
        learn(con, now)
        bucket = int(now) // 3600 % 24
        self.normal = {(h, m): (mean, std, n) for h, m, mean, std, n in
                       con.execute('SELECT host, metric, mean, std, n FROM baselines WHERE bucket=?', (bucket,))}
        self.first = {(h, m): f for h, m, f in con.execute('SELECT host, metric, first FROM baseline_hosts')}
        self.recent = {(h, m): v for h, m, v in con.execute(
            "SELECT host, metric, avg(value) FROM metrics WHERE ts>=? AND metric IN ('cpu','memory') AND value IS NOT NULL GROUP BY host, metric",
            (int(now) - RECENT,))}
        self.growth = {(h, m): (slope, n, span) for h, m, slope, n, span in con.execute('SELECT host, metric, per_day, n, span FROM growth')}

    def _setting(self, key):
        import hxalerts
        return hxalerts.smart(key, self.cfg)

    def usage(self, host, metric, cfg=None):
        """(level, message, info) for CPU or memory against the device's normal at this hour. cfg: the device's own
        warning settings (its policies), else the server's."""
        import hxalerts
        cfg = cfg or self.cfg
        rule = 'baseline.' + metric
        what = {'cpu': 'CPU', 'memory': 'Memory'}[metric]
        days = self._setting('learn_days')
        first = self.first.get((host, metric))
        have = (self.now - first) / 86400 if first is not None else 0
        b = self.normal.get((host, metric))
        if b is None or have < days or b[2] < max(3, int(days * 0.7)):
            return 'unknown', 'Learning %s normal: %d of %d days' % (what.lower(), min(int(have), days), days), {'learning': True, 'days': round(have, 1), 'need': days}
        mean, std, _ = b
        spread = max(std, MIN_SPREAD)
        margin = hxalerts.value(rule, cfg)
        limit = mean + max(SIGMA[self._setting('sensitivity')] * spread, margin)
        info = {'learning': False, 'mean': round(mean, 1), 'low': round(max(0.0, mean - spread), 1),
                'high': round(min(100.0, mean + spread), 1), 'limit': round(limit, 1)}
        v = self.recent.get((host, metric))
        normal = 'normally %d-%d%% at this hour' % (round(info['low']), round(info['high']))
        if v is None:
            return 'unknown', 'No recent samples; ' + normal, info
        info['value'] = round(v, 1)
        if not hxalerts.on(rule, cfg):
            return 'healthy', 'Learned baseline alerts are off', info
        if v > limit:
            return hxalerts.level(rule, cfg), '%s %d%% for 15 minutes, %s' % (what, round(v), normal), info
        return 'healthy', '%s %d%%, %s' % (what, round(v), normal), info

    def disk(self, host, mount, used, cfg=None):
        """(level, message, info) for one filesystem: when it will be full at its recent growth."""
        import hxalerts
        cfg = cfg or self.cfg
        g = self.growth.get((host, 'disk:' + mount))
        if used is None:
            return 'unknown', 'No sample', {}
        if g is None or g[0] is None or g[1] < 24 or g[2] < 1:
            return 'unknown', 'Learning disk growth (needs a day of history)', {'learning': True}
        per_day = g[0]
        info = {'learning': False, 'per_day': round(per_day, 2)}
        if per_day < MIN_GROWTH:
            return 'healthy', 'Not growing (%+.2f points a day over 7 days)' % per_day, info
        days_left = max(0.0, (100 - used) / per_day)
        info['days_left'] = round(days_left, 1)
        msg = 'Full in about %s at the growth of the last 7 days (%+.1f points a day)' % (_days(days_left), per_day)
        if hxalerts.on('forecast.disk_full', cfg) and days_left <= hxalerts.value('forecast.disk_full', cfg):
            return hxalerts.level('forecast.disk_full', cfg), msg, info
        return 'healthy', msg, info


def _days(d):
    if d < 1:
        return '%d hours' % max(1, round(d * 24))
    return '%d day%s' % (round(d), '' if round(d) == 1 else 's')
