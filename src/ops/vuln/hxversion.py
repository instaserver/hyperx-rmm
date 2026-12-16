"""Package version comparison for Vulnerability Intelligence: Debian/Ubuntu (dpkg), RPM, Alpine (apk) and Windows build numbers.

compare(kind, a, b) returns -1, 0 or 1. Standard library only, so it runs on the server without dpkg or rpm.
"""
import re


# ---------------------------------------------------------------------------------------------- dpkg
def _dpkg_order(c):
    if c == '~': return -1
    if c.isdigit(): return 0
    if not c: return 0
    if c.isalpha(): return ord(c)
    return ord(c) + 256


def _dpkg_part(a, b):
    """Compare upstream_version or debian_revision with the dpkg algorithm (lexical runs then numeric runs)."""
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _dpkg_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc: return -1 if ac < bc else 1
            i += 1; j += 1
        while i < len(a) and a[i] == '0': i += 1
        while j < len(b) and b[j] == '0': j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff: first_diff = (a[i] > b[j]) - (a[i] < b[j])
            i += 1; j += 1
        if i < len(a) and a[i].isdigit(): return 1
        if j < len(b) and b[j].isdigit(): return -1
        if first_diff: return first_diff
    return 0


def _dpkg_split(v):
    v = v.strip()
    epoch, sep, rest = v.partition(':')
    if not sep or not epoch.isdigit(): epoch, rest = '0', v
    upstream, sep, revision = rest.rpartition('-')
    if not sep: upstream, revision = rest, ''
    return int(epoch), upstream, revision


def dpkg_compare(a, b):
    ea, ua, ra = _dpkg_split(a); eb, ub, rb = _dpkg_split(b)
    if ea != eb: return -1 if ea < eb else 1
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


# ---------------------------------------------------------------------------------------------- rpm
_RPM_SEG = re.compile(r'~|\^|[0-9]+|[A-Za-z]+')


def _rpmvercmp(a, b):
    if a == b: return 0
    sa, sb = _RPM_SEG.findall(a), _RPM_SEG.findall(b)
    while sa or sb:
        x = sa.pop(0) if sa else None; y = sb.pop(0) if sb else None
        if x == '~' or y == '~':
            if x != y: return -1 if x == '~' else 1
            continue
        if x == '^' or y == '^':
            if x is None: return -1
            if y is None: return 1
            if x != y: return 1 if x == '^' else -1
            continue
        if x is None: return -1
        if y is None: return 1
        if x.isdigit() != y.isdigit(): return 1 if x.isdigit() else -1
        if x.isdigit():
            xi, yi = int(x), int(y)
            if xi != yi: return -1 if xi < yi else 1
        elif x != y: return -1 if x < y else 1
    return 0


def rpm_compare(a, b):
    def split(v):
        e, sep, rest = v.partition(':')
        if not sep or not e.isdigit(): e, rest = '0', v
        ver, sep, rel = rest.rpartition('-')
        if not sep: ver, rel = rest, ''
        return int(e), ver, rel
    ea, va, ra = split(a); eb, vb, rb = split(b)
    if ea != eb: return -1 if ea < eb else 1
    return _rpmvercmp(va, vb) or (_rpmvercmp(ra, rb) if ra and rb else 0)


# ---------------------------------------------------------------------------------------------- apk (Alpine)
_APK = re.compile(r'(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~[0-9a-f]+)?(?:-r(\d+))?')
_APK_SUFFIX = {'alpha': -4, 'beta': -3, 'pre': -2, 'rc': -1, '': 0, 'cvs': 1, 'svn': 2, 'git': 3, 'hg': 4, 'p': 5}


def _apk_key(v):
    m = _APK.fullmatch(v.strip())
    if not m: raise ValueError('Not an apk version: ' + str(v)[:60])
    nums = [int(x) for x in m.group(1).split('.')]
    suffixes = [(_APK_SUFFIX[s.rstrip('0123456789')], int(s[len(s.rstrip('0123456789')):] or 0)) for s in m.group(3).split('_')[1:]]
    return nums, ord(m.group(2)) if m.group(2) else 0, suffixes, int(m.group(4) or 0)


def apk_compare(a, b):
    """Alpine package versions: numbers, an optional letter, _alpha.._rc (before the release) or _p and friends (after
    it), then the package revision -rN."""
    na, la, sa, ra = _apk_key(a); nb, lb, sb, rb = _apk_key(b)
    for x, y in zip(na, nb):
        if x != y: return -1 if x < y else 1
    if len(na) != len(nb): return -1 if len(na) < len(nb) else 1
    if la != lb: return -1 if la < lb else 1
    for i in range(max(len(sa), len(sb))):
        x = sa[i] if i < len(sa) else (0, 0); y = sb[i] if i < len(sb) else (0, 0)
        if x != y: return -1 if x < y else 1
    return (ra > rb) - (ra < rb)


# ---------------------------------------------------------------------------------------------- Windows builds
def build_tuple(v):
    """'10.0.20348.2966' -> (10, 0, 20348, 2966). Missing parts count as 0; a bad value gives None."""
    parts = str(v).strip().split('.')
    if not 1 <= len(parts) <= 4 or not all(p.isdigit() for p in parts): return None
    return tuple(int(p) for p in parts) + (0,) * (4 - len(parts))


def build_compare(a, b):
    ta, tb = build_tuple(a), build_tuple(b)
    if ta is None or tb is None: raise ValueError('Not a Windows build number')
    return (ta > tb) - (ta < tb)


def compare(kind, a, b):
    if kind in ('dpkg', 'deb', 'Debian', 'Ubuntu'): return dpkg_compare(a, b)
    if kind == 'rpm': return rpm_compare(a, b)
    if kind == 'apk': return apk_compare(a, b)
    if kind == 'build': return build_compare(a, b)
    raise ValueError('Unknown version scheme: ' + str(kind))
