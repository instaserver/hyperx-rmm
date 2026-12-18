#!/usr/bin/env python3
"""Build src/ops/web/hx-icons.js, the icon library of the Application directory, from Simple Icons.

Simple Icons (https://simpleicons.org) is released under CC0 1.0. The logos stay trademarks of their owners; HyperX RMM
only shows them next to a link to that product (see docs/APP-DIRECTORY.md). Icons whose Simple Icons entry names a
licence other than a permissive one are left out.

Usage (the package comes from the npm registry; nothing is installed):
    npm pack simple-icons && mkdir si && tar xzf simple-icons-*.tgz -C si
    python3 tools/build_app_icons.py si/package
"""
import json, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / 'src' / 'ops' / 'web' / 'hx-icons.js'
BRAND_OUT = ROOT / 'src' / 'ops' / 'web' / 'hx-brand.js'
# The product logos of the integrations, small enough to load on every page (navigation, admin pages, integration cards).
BRANDS = ('proxmox', 'portainer', 'docker', 'synology', 'homeassistant', 'opnsense', 'pfsense', 'ubiquiti', 'truenas')

# Category -> Simple Icons slugs. Popular home lab and self-hosted platforms; none needs an integration.
LIBRARY = {
    'Virtualization and storage': ['proxmox', 'vmware', 'docker', 'portainer', 'kubernetes', 'k3s', 'rancher', 'ceph', 'truenas',
                                   'unraid', 'synology', 'qnap', 'openmediavault', 'minio', 'cockpit', 'webmin'],
    'Network': ['pfsense', 'opnsense', 'openwrt', 'ubiquiti', 'mikrotik', 'tplink', 'netgear', 'fortinet', 'wireguard', 'openvpn',
                'tailscale', 'zerotier', 'cloudflare', 'pihole', 'adguard', 'traefikproxy', 'nginx', 'nginxproxymanager', 'caddy',
                'speedtest'],
    'Media': ['plex', 'jellyfin', 'emby', 'sonarr', 'radarr', 'qbittorrent', 'transmission', 'audiobookshelf', 'calibreweb', 'immich',
              'frigate'],
    'Home automation': ['homeassistant', 'nodered', 'esphome', 'zigbee2mqtt', 'eclipsemosquitto', 'mqtt', 'openhab', 'homebridge',
                        'octoprint'],
    'Monitoring': ['grafana', 'prometheus', 'influxdb', 'uptimekuma', 'netdata', 'checkmk', 'graylog', 'opensearch', 'elasticsearch',
                   'kibana', 'ntfy', 'watchtower'],
    'Security and identity': ['vaultwarden', 'bitwarden', 'authentik', 'keycloak', 'authelia', 'vault'],
    'Files and productivity': ['nextcloud', 'owncloud', 'syncthing', 'paperlessngx', 'bookstack', 'wikidotjs', 'outline', 'joplin',
                               'trilium', 'obsidian', 'mealie', 'grocy', 'vikunja', 'baserow', 'actualbudget', 'fireflyiii', 'freshrss',
                               'wallabag', 'karakeep', 'n8n', 'changedetection', 'homepage', 'homarr'],
    'Communication': ['matrix', 'element', 'mattermost', 'rocketdotchat', 'jitsi'],
    'Development': ['gitea', 'forgejo', 'gitlab', 'github', 'jenkins', 'drone', 'ansible', 'terraform', 'coder', 'vscodium', 'ollama'],
    'Databases': ['postgresql', 'mariadb', 'mysql', 'redis', 'rabbitmq', 'phpmyadmin', 'adminer'],
    'Backup': ['veeam', 'duplicati', 'borgbackup', 'rclone', 'backblaze', 'wasabi'],
    'Operating systems': ['linux', 'debian', 'ubuntu'],
}
# Simple Icons colours that are hard to read on the dark theme, replaced by the product's other official colour.
HEX = {'docker': '2496ED'}
NUM = re.compile(r'[-+]?(?:\d*\.\d+|\d+\.?)(?:[eE][-+]?\d+)?')


def bbox(d):
    """Bounding box of an SVG path from its points and control points (close enough to crop a wordmark)."""
    xs, ys = [], []; x = y = sx = sy = 0.0; i = 0; cmd = None; n = len(d)
    arity = dict(M=2, L=2, H=1, V=1, C=6, S=4, Q=4, T=2, A=7, Z=0)
    def number(flag=False):
        nonlocal i
        while i < n and d[i] in ' ,\t\n': i += 1
        if flag: i += 1; return float(d[i - 1])
        m = NUM.match(d, i); i = m.end(); return float(m[0])
    while i < n:
        while i < n and d[i] in ' ,\t\n': i += 1
        if i >= n: break
        if d[i].isalpha(): cmd = d[i]; i += 1
        elif cmd in 'Mm': cmd = 'l' if cmd == 'm' else 'L'
        up = cmd.upper(); rel = cmd.islower()
        if up == 'Z': x, y = sx, sy; continue
        a = [number(flag=(up == 'A' and k in (3, 4))) for k in range(arity[up])]
        if up == 'H': x = a[0] + (x if rel else 0)
        elif up == 'V': y = a[0] + (y if rel else 0)
        else:
            pts = list(zip(a[-2::-2][::-1], a[-1::-2][::-1])) if up != 'A' else [(a[5], a[6])]
            if up in 'CSQ':
                for px, py in pts[:-1]: xs.append(px + (x if rel else 0)); ys.append(py + (y if rel else 0))
            nx, ny = pts[-1]; x, y = (nx + x, ny + y) if rel else (nx, ny)
        if up == 'M': sx, sy = x, y
        xs.append(x); ys.append(y)
    return min(xs), min(ys), max(xs), max(ys)


def view(d):
    """A tight viewBox for wordmarks (much wider than tall), so they fill the space they get; None for square logos."""
    x0, y0, x1, y1 = bbox(d); x0, x1 = max(0, x0), min(24, x1); y0, y1 = max(0, y0), min(24, y1)
    w, h = x1 - x0, y1 - y0
    if h <= 0 or w / h < 2.2: return None
    pad = h * 0.08
    return f'{x0 - pad:.2f} {y0 - pad:.2f} {w + 2 * pad:.2f} {h + 2 * pad:.2f}'


PERMISSIVE = {None, 'CC0-1.0', 'MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC'}

BRAND_JS = r'''// HyperX RMM product logos for the integrations. Generated by tools/build_app_icons.py from Simple Icons @VERSION@
// (CC0 1.0, https://simpleicons.org); the logos are trademarks of their owners. Do not edit by hand.
// <span data-logo="proxmox"></span> is filled with the logo; hxLogo('proxmox') returns a new <svg>.
(()=>{'use strict';
const B=@DATA@;
// A package box for the package mirror (no single product), and a NAS for the narrow navigation (Synology's logo is a
// wordmark that cannot be read at that size; the integration page and cards show the wordmark).
B['nas']={t:'Synology',h:B.synology.h,p:'M5 2h14a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zm0 2v7h14V4zm0 9v7h14v-7zm2-7h2v3H7zm0 9h2v3H7zm9-8.5a1 1 0 1 1 0 2 1 1 0 0 1 0-2zm0 9a1 1 0 1 1 0 2 1 1 0 0 1 0-2z'};
B.shield={t:'Vulnerability feeds',h:'FB7185',p:'M12 1 3 4.5v6.2c0 5.6 3.8 10.4 9 12.3 5.2-1.9 9-6.7 9-12.3V4.5zm0 2.15 7 2.72v4.83c0 4.5-2.9 8.4-7 10.1-4.1-1.7-7-5.6-7-10.1V5.87zM11 7v6h2V7zm0 8v2h2v-2z'};
B.mirror={t:'Package mirror',h:'7DD3FC',p:'M12 1.5 2 6.5v11l10 5 10-5v-11zm0 2.24 7.5 3.76L12 11.26 4.5 7.5zM4 9.12l7 3.5v7.76l-7-3.5zm9 11.26v-7.76l7-3.5v7.76z'};
B.ups={t:'UPS',h:'FACC15',p:'M2 7a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v1h1a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-1v1a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2zm2 0v10h14V7zm7.5 1L7 13h3.5l-1 3L14 11h-3.5z'};
B.siem={t:'SIEM export',h:'A78BFA',p:'M3 4h18v3H3zm0 6.5h18v3H3zM3 17h12v3H3z'};
B.ticket={t:'Ticketing',h:'60A5FA',p:'M2 6a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v3a3 3 0 0 0 0 6v3a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-3a3 3 0 0 0 0-6z'};
B.intune={t:'Intune and Entra ID',h:'38BDF8',p:'M4 4h16a1 1 0 0 1 1 1v10H3V5a1 1 0 0 1 1-1zM1 17h22v2a1 1 0 0 1-1 1H2a1 1 0 0 1-1-1z'};
// ITSM systems for the Tickets page's getting-started wizard. Jira and Zendesk from Simple Icons 16.41.0 (CC0 1.0), in
// their lighter brand colours for the dark theme; ServiceNow is not in Simple Icons, so a plain service-desk glyph.
B.jira={t:'Jira',h:'2684FF',p:'M11.571 11.513H0a5.218 5.218 0 0 0 5.232 5.215h2.13v2.057A5.215 5.215 0 0 0 12.575 24V12.518a1.005 1.005 0 0 0-1.005-1.005zm5.723-5.756H5.736a5.215 5.215 0 0 0 5.215 5.214h2.129v2.058a5.218 5.218 0 0 0 5.215 5.214V6.758a1.001 1.001 0 0 0-1.001-1.001zM23.013 0H11.455a5.215 5.215 0 0 0 5.215 5.215h2.129v2.057A5.215 5.215 0 0 0 24 12.483V1.005A1.001 1.001 0 0 0 23.013 0Z'};
B.zendesk={t:'Zendesk',h:'D1F470',p:'M12.914 2.904V16.29L24 2.905H12.914zM0 2.906C0 5.966 2.483 8.45 5.543 8.45s5.542-2.484 5.543-5.544H0zm11.086 4.807L0 21.096h11.086V7.713zm7.37 7.84c-3.063 0-5.542 2.48-5.542 5.543H24c0-3.06-2.48-5.543-5.543-5.543z'};
B.servicenow={t:'ServiceNow',h:'62D84E',p:'M12 2a9 9 0 0 0-9 9v4a3 3 0 0 0 3 3h2v-7H5a7 7 0 0 1 14 0h-3v7h3v1a2 2 0 0 1-2 2h-4v2h4a4 4 0 0 0 4-4v-7a9 9 0 0 0-9-9z'};
B.webhook={t:'Webhook',h:'F472B6',p:'M2 21 23 12 2 3v7l15 2-15 2z'};
const NS='http://www.w3.org/2000/svg';
function hxLogo(slug,title){const b=B[slug];if(!b)return null;const s=document.createElementNS(NS,'svg');s.setAttribute('viewBox',b.v||'0 0 24 24');s.setAttribute('class','hx-logo hx-logo-'+slug+(b.v?' hx-wordmark':''));s.style.color='#'+b.h;
 if(title){s.setAttribute('role','img');const t=document.createElementNS(NS,'title');t.textContent=b.t;s.append(t);}else s.setAttribute('aria-hidden','true');
 const p=document.createElementNS(NS,'path');p.setAttribute('d',b.p);p.setAttribute('fill','currentColor');s.append(p);return s;}
function fill(root){for(const e of (root||document).querySelectorAll('[data-logo]:empty')){const s=hxLogo(e.dataset.logo,e.hasAttribute('data-logo-title'));if(s)e.append(s);}}
window.hxLogo=hxLogo;window.hxLogoFill=fill;
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',()=>fill());else fill();
})();
'''


def main(pkg):
    pkg = pathlib.Path(pkg)
    data = json.loads((pkg / 'data' / 'simple-icons.json').read_text())
    data = data if isinstance(data, list) else data['icons']
    meta = {x['slug']: x for x in data if 'slug' in x}
    version = json.loads((pkg / 'package.json').read_text())['version']
    out, skipped = [], []
    for cat, slugs in LIBRARY.items():
        for slug in slugs:
            m = meta.get(slug)
            lic = (m or {}).get('license', {}) or {}
            if not m or lic.get('type') not in PERMISSIVE:
                skipped.append(slug); continue
            svg = (pkg / 'icons' / (slug + '.svg')).read_text()
            path = re.search(r'<path d="([^"]+)"', svg)[1]
            assert re.fullmatch(r'[0-9A-Za-z.,\- ]+', path), slug
            hexv = HEX.get(slug, m['hex']).upper(); assert re.fullmatch(r'[0-9A-F]{6}', hexv), slug
            x = dict(s=slug, t=m['title'], h=hexv, c=cat, p=path); v = view(path)
            if v: x['v'] = v  # wordmark: draw it with this viewBox
            out.append(x)
    body = ',\n'.join(json.dumps(x, separators=(',', ':'), ensure_ascii=False) for x in out)
    OUT.write_text('// HyperX RMM application icon library. Generated by tools/build_app_icons.py from Simple Icons '
                   f'{version} (CC0 1.0, https://simpleicons.org).\n// Logos are trademarks of their owners and are shown '
                   'only next to a link to that product. Do not edit by hand.\n'
                   f"window.HX_ICONS={{source:'Simple Icons {version}',icons:[\n{body}\n]}};\n")
    brands = {x['s']: {k: v for k, v in x.items() if k in 'thpv'} for x in out if x['s'] in BRANDS}
    assert set(brands) == set(BRANDS)
    BRAND_OUT.write_text(BRAND_JS.replace('@VERSION@', version).replace('@DATA@', json.dumps(brands, separators=(',', ':'))))
    print(f'{len(out)} icons written to {OUT.relative_to(ROOT)}' + (f'; left out: {", ".join(skipped)}' if skipped else ''))


if __name__ == '__main__':
    if len(sys.argv) != 2: sys.exit(__doc__)
    main(sys.argv[1])
