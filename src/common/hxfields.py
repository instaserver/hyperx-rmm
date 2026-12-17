#!/usr/bin/env python3
"""HX CUSTOM FIELDS 1.1: custom fields for Script Library scripts.

Reading. A script that mentions a field gets its value as a variable in front of the script, the same way vault
secrets and parameters are handed over (values are data, never code):

    HX_FIELD_<key>          the device's own value of a device field          Bash: $HX_FIELD_site
    HX_CLIENT_FIELD_<key>   the value of a client field for the device's client   PowerShell: $env:HX_CLIENT_FIELD_tier
    HX_CLIENT_NAME          the name of the device's client

Only names the script itself mentions are set, and every one of them is set (empty when there is no value), so a
script can test for an empty value without tripping over `set -u`.

Writing. A line the script prints as

    HX_FIELD key=value

saves value in the field with that key: a device field for this device, or a client field for the device's client.
Only fields an administrator marked "Scripts may write" take values from scripts; each value is checked against the
field's type like a value typed on the device page, and an empty value clears the field. Values are saved only when
the script finished with exit code 0. Every write is in the Recent changes of Groups & tags as
"Script <name> on <device>", and the run's results show each field written (field.<key>) or why it was refused.
"""
import base64, re

import hxgroups

READ = re.compile(r'\bHX_(CLIENT_)?FIELD_([a-z][a-z0-9_]{0,31})\b')
CLIENT_NAME = re.compile(r'\bHX_CLIENT_NAME\b')
WRITE = re.compile(r'^[ \t]*HX_FIELD[ \t]+([a-z][a-z0-9_]{0,31})[ \t]*=[ \t]*(.*?)[ \t]*$', re.M)
MAX_WRITES = 20


def references(body):
    """(device keys, client keys, wants client name) the script mentions."""
    dev, cli = set(), set()
    for client, key in READ.findall(body or ''):
        (cli if client else dev).add(key)
    return sorted(dev), sorted(cli), bool(CLIENT_NAME.search(body or ''))


def variables(host, body):
    """{variable name: value} for the fields this script mentions, read for this device."""
    dev, cli, want_name = references(body)
    if not (dev or cli or want_name):
        return {}
    v = hxgroups.values_for(host)
    out = {'HX_FIELD_' + k: v['device'].get(k, '') for k in dev}
    out.update({'HX_CLIENT_FIELD_' + k: v['client'].get(k, '') for k in cli})
    if want_name:
        with hxgroups.db() as c:
            row = c.execute('SELECT name FROM clients WHERE id=?', (v['client_id'],)).fetchone() if hxgroups._has(c, 'clients') else None
        out['HX_CLIENT_NAME'] = row['name'] if row else 'Default'
    return out


def prepare(shell, body, values):
    """The script with the values set in front, as environment variables (Bash: exported and single-quoted;
    PowerShell: $env:..., Base64-encoded). A PowerShell script that starts with param(...) runs as a script block."""
    if not values:
        return body
    if shell == 'bash':
        return '\n'.join("export %s='%s'" % (n, v.replace("'", "'\\''")) for n, v in sorted(values.items())) + '\n' + body
    import hxvault
    pre = '\r\n'.join("$env:%s = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))"
                      % (n, base64.b64encode(v.encode()).decode()) for n, v in sorted(values.items())) + '\r\n'
    start = hxvault._ps_skip_header(body)
    if re.match(r'(\[CmdletBinding[^\]]*\]\s*)?param\s*\(', body[start:], re.I):
        return pre + '& {\r\n' + body + '\r\n}\r\nexit $LASTEXITCODE\r\n'
    return pre + body


def writes_of(output):
    """{key: value} from the HX_FIELD key=value lines of a device's output (the last value of a key wins)."""
    out = {}
    t = output.decode('utf-8', 'replace') if isinstance(output, (bytes, bytearray)) else output or ''
    for k, v in WRITE.findall(t.replace('\r', '')):
        if k in out or len(out) < MAX_WRITES:
            out[k] = v
    return out


def save(host, writes, actor):
    """Save the values a script printed for this device. Returns {key: 'saved' or the reason it was refused}.
    Each field is saved on its own, so one refused value does not stop the others."""
    result = {}
    if not writes:
        return result
    host = hxgroups.host(str(host).upper())
    for key, value in writes.items():
        try:
            with hxgroups.db(write=True) as c:
                f = next((x for x in hxgroups.field_defs(c) if x['key'] == key), None)
                hxgroups.need(f, 'no such field')
                target = host if f['scope'] == 'device' else hxgroups.client_map(c).get(host, hxgroups.DEFAULT_CLIENT)
                hxgroups.set_values(c, f['scope'], target, {key: value}, actor, script=True)
                hxgroups.log(c, actor, 'Set %s field %s%s' % ('custom' if f['scope'] == 'device' else 'client', f['label'],
                                                              '' if f['scope'] == 'device' else ' (client of %s)' % host))
            result[key] = 'saved' if value != '' else 'cleared'
        except hxgroups.Error as e:
            result[key] = 'refused: ' + str(e)[:150]
        except Exception as e:   # the store is unavailable: the run itself still counts
            result[key] = 'refused: custom fields store unavailable (%s)' % type(e).__name__
    return result
