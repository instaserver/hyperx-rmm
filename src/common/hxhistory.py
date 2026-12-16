"""HyperX RMM metric history: hourly and daily rollups next to the raw samples, so charts reach back years.

The collectors keep every sample for raw_days. Each run also folds the samples into an hourly table (average, peak,
low and sample count per hour) and the hours into a daily table, kept for hourly_days and daily_days. Charts pick the
finest table that still covers the range asked for. Days and hours are UTC.

Settings in /etc/hyperx-rmm/history.json (root-owned, world-readable, no secrets in it), written by Update Center from
Settings -> Metric history. A missing or damaged file means the defaults:

  {"raw_days": 31, "hourly_days": 400, "daily_days": 1830}

Works on any SQLite table shaped (ts INTEGER, <name column> TEXT, metric TEXT, value REAL): the dashboard collector
(ops4.py, column "name") and Sentinel (column "host") both use it. The rollups are <table>_hour and <table>_day with
columns (ts, name, metric, avg, peak, low, n); how far they are filled is kept in history_rollup.
"""
import json, os, pathlib, tempfile

FILE = pathlib.Path(os.environ.get('HXRMM_HISTORY', '/etc/hyperx-rmm/history.json'))
LIMITS = {'raw_days': (7, 90, 31), 'hourly_days': (31, 1100, 400), 'daily_days': (90, 3700, 1830)}   # min, max, default
HOUR, DAY = 3600, 86400
CHUNK = 7 * DAY          # most raw data folded per run, so a first run on a large database stays short
RANGES = {1: 600, 7: 3600, 30: 14400, 90: 21600, 365: DAY, 1825: 7 * DAY}   # chart range (days): bucket seconds
_cache = {'key': None, 'value': None}


def defaults():
    return {k: v[2] for k, v in LIMITS.items()}


def normalize(raw):
    """Validate settings and fill defaults. Raises ValueError on anything invalid."""
    d = defaults()
    if raw in (None, {}):
        return d
    if not isinstance(raw, dict):
        raise ValueError('Expected an object')
    for k, (lo, hi, _) in LIMITS.items():
        v = raw.get(k)
        if v is None:
            continue
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v != int(v) or not lo <= v <= hi:
            raise ValueError('%s must be a whole number of days from %d to %d' % (k.replace('_', ' ').capitalize(), lo, hi))
        d[k] = int(v)
    if not d['raw_days'] <= d['hourly_days'] <= d['daily_days']:
        raise ValueError('Keep raw samples no longer than hourly averages, and hourly averages no longer than daily ones')
    return d


def load(path=None):
    """The current settings. Never raises: a missing, unreadable or invalid file gives the defaults."""
    p = pathlib.Path(path or FILE)
    try:
        st = p.stat(); key = (str(p), st.st_mtime_ns, st.st_size)
    except OSError:
        return defaults()
    if _cache['key'] == key:
        return dict(_cache['value'])
    try:
        value = normalize(json.loads(p.read_text()))
    except (OSError, ValueError):
        value = defaults()
    _cache.update(key=key, value=value)
    return dict(value)


def save(cfg, path=None):
    cfg = normalize(cfg); path = pathlib.Path(path or FILE)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.history-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(cfg, f, indent=2); f.write('\n'); f.flush(); os.fchmod(f.fileno(), 0o644); os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return cfg


def ensure(con, table):
    for suffix in ('hour', 'day'):
        t = table + '_' + suffix
        con.execute('CREATE TABLE IF NOT EXISTS %s(ts INTEGER, name TEXT, metric TEXT, avg REAL, peak REAL, low REAL, n INTEGER, '
                    'PRIMARY KEY(name, metric, ts))' % t)
        con.execute('CREATE INDEX IF NOT EXISTS %s_ts ON %s(ts)' % (t, t))
    con.execute('CREATE TABLE IF NOT EXISTS history_rollup(key TEXT PRIMARY KEY, value INTEGER)')


def _mark(con, key, default):
    r = con.execute('SELECT value FROM history_rollup WHERE key=?', (key,)).fetchone()
    return r[0] if r else default


def rollup(con, now, table='metrics', column='name', cfg=None):
    """Fold new raw samples into hours and hours into days, then drop what is past its retention. The newest periods
    are folded again on every run, so a late sample and the current hour and day are counted."""
    cfg = cfg or load(); now = int(now); ensure(con, table)
    hour_t, day_t = table + '_hour', table + '_day'
    first = con.execute('SELECT min(ts) FROM %s' % table).fetchone()[0]
    if first is not None:
        start = min(_mark(con, table + ':hour', first // HOUR * HOUR), now // HOUR * HOUR - 2 * HOUR)
        start = max(start, first // HOUR * HOUR)
        end = min(now // HOUR * HOUR + HOUR, start + CHUNK)
        con.execute('INSERT OR REPLACE INTO %s SELECT (ts/%d)*%d, %s, metric, avg(value), max(value), min(value), count(*) FROM %s '
                    'WHERE ts>=? AND ts<? AND value IS NOT NULL GROUP BY ts/%d, %s, metric' % (hour_t, HOUR, HOUR, column, table, HOUR, column),
                    (start, end))
        con.execute('INSERT OR REPLACE INTO history_rollup VALUES(?,?)', (table + ':hour', min(end, now // HOUR * HOUR - HOUR)))
        dstart = min(_mark(con, table + ':day', start // DAY * DAY), start // DAY * DAY)
        con.execute('INSERT OR REPLACE INTO %s SELECT (ts/%d)*%d, name, metric, sum(avg*n)/sum(n), max(peak), min(low), sum(n) FROM %s '
                    'WHERE ts>=? AND ts<? GROUP BY ts/%d, name, metric' % (day_t, DAY, DAY, hour_t, DAY), (dstart, end))
        con.execute('INSERT OR REPLACE INTO history_rollup VALUES(?,?)', (table + ':day', min(end, now) // DAY * DAY))
    # Raw samples go only once they are folded into hours (a first run works through old data a week at a time).
    con.execute('DELETE FROM %s WHERE ts<?' % table, (min(now - cfg['raw_days'] * DAY, _mark(con, table + ':hour', 0)),))
    con.execute('DELETE FROM %s WHERE ts<?' % hour_t, (now - cfg['hourly_days'] * DAY,))
    con.execute('DELETE FROM %s WHERE ts<?' % day_t, (now - cfg['daily_days'] * DAY,))


def source(days, step, cfg=None, table='metrics'):
    """(table, value column, resolution) of the finest store that covers `days` at `step` seconds per bucket."""
    cfg = cfg or load()
    for t, keep, res in ((table, cfg['raw_days'], 1), (table + '_hour', cfg['hourly_days'], HOUR), (table + '_day', cfg['daily_days'], DAY)):
        if days <= keep and res <= step:
            return t, res
    return table + '_day', DAY


def series(con, name, metric, days, now, column='name', table='metrics', cfg=None):
    """Chart buckets for one series: {'step', 'source', 'points': [{ts, avg, peak, n}]}; empty buckets have n=0."""
    if days not in RANGES:
        raise ValueError('Unknown range')
    step = RANGES[days]; now = int(now); start = (now - days * DAY) // step * step; last = now // step * step
    t, res = source(days, step, cfg, table)
    if res == 1:
        q = ('SELECT (ts/?)*? AS bucket, avg(value) AS avg, max(value) AS peak, count(*) AS n FROM %s '
             'WHERE %s=? AND metric=? AND ts>=? AND ts<=? GROUP BY bucket' % (t, column))
    else:
        q = ('SELECT (ts/?)*? AS bucket, sum(avg*n)/sum(n) AS avg, max(peak) AS peak, sum(n) AS n FROM %s '
             'WHERE name=? AND metric=? AND ts>=? AND ts<=? GROUP BY bucket' % t)
    found = {r[0]: r for r in con.execute(q, (step, step, name, metric, start, now))}
    points = [dict(ts=b, avg=found[b][1], peak=found[b][2], n=found[b][3]) if b in found else dict(ts=b, avg=None, peak=None, n=0)
              for b in range(start, last + 1, step)]
    return {'step': step, 'source': {1: 'samples', HOUR: 'hourly', DAY: 'daily'}[res], 'points': points}


def average(con, name, metric, seconds, now, column='name', table='metrics', cfg=None):
    """Mean of a series over the last `seconds`, from the finest store that covers it (None without samples)."""
    cfg = cfg or load(); days = seconds / DAY; since = int(now - seconds)
    if days <= cfg['raw_days']:
        r = con.execute('SELECT avg(value) FROM %s WHERE %s=? AND metric=? AND ts>=?' % (table, column), (name, metric, since)).fetchone()
    else:
        t = table + ('_hour' if days <= cfg['hourly_days'] else '_day')
        r = con.execute('SELECT sum(avg*n)/sum(n) FROM %s WHERE name=? AND metric=? AND ts>=?' % t, (name, metric, since)).fetchone()
    return None if r is None or r[0] is None else round(r[0], 3)


def oldest(con, table='metrics'):
    """The oldest time any store still covers (None when empty)."""
    try:
        values = [con.execute('SELECT min(ts) FROM %s' % t).fetchone()[0] for t in (table, table + '_hour', table + '_day')]
    except Exception:
        values = [con.execute('SELECT min(ts) FROM %s' % table).fetchone()[0]]
    values = [v for v in values if v is not None]
    return min(values) if values else None
