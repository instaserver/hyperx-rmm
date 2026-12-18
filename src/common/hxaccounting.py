#!/usr/bin/env python3
"""HyperX RMM accounting export (HX ACCOUNTING 1.0): billable time to QuickBooks and Xero.

Turns the monthly billing summary of HX PSA (hxpsa.billing: billable time per client, rounded, at the client's rate,
past the contract hours) into files that the accounting products import themselves. No account, token or
connection is needed: you download a file and import it.

Targets
  qbo    QuickBooks Online: an invoice CSV for Sales > Invoices > Import invoices (Settings > Import data >
         Invoices). One row per invoice line; rows with the same InvoiceNo make one invoice.
  xero   Xero: a sales invoice CSV for Business > Invoices > Import, in the columns of Xero's own template. The
         invoices arrive as drafts to review and approve.
  qbd    QuickBooks Desktop: time activities (IIF, TIMEACT) for File > Utilities > Import > IIF Files. Each billable
         entry becomes a time activity for the customer and employee, marked billable, so Invoice for Time & Expenses
         picks it up. Contract hours are not applied: QuickBooks does the billing.

Invoices (qbo, xero)
  One invoice per client and month with something to charge. Lines: one per ticket (hours and the client's rate),
  or one line for the month (Settings: detail). A client with contract hours gets one line for the hours past the
  contract. The invoice is dated the last day of the month and due after the payment terms. Numbers come from the
  prefix and the next number in the settings and are given out when a file is made.

Customers
  Each client is exported under its HyperX RMM name unless a customer name in the accounting product is set
  (Accounting export > Customers). The name must match the customer (QuickBooks) or contact (Xero) exactly, or the
  import creates a new one. A client can be left out of every export.

Exports
  Every file made is recorded per client: target, month, invoice number, hours and amount. A client already exported
  for that month and target is not exported again unless asked; when its time changed since the export, the page
  says so.

HyperX RMM is licensed for non-commercial use. The export adds up hours and the rates you entered; your accounting
product issues the invoices.

Storage: the HX PSA store (/var/lib/hyperx-rmm/psa/psa.sqlite3), tables acct_*, in the nightly self-backup.

Who may do what (hxrbac)
  Seeing the page and making files: people whose role is not limited to clients or device groups (like the billing
  summary) with the Tickets and time permission. Customer names and export settings: Settings.

Command line (run as root on the server):

    hxaccounting.py preview TARGET YYYY-MM   the invoices of a month, as JSON (nothing is recorded)
"""
import calendar, csv, datetime, io, json, re, sys, time

import hxpsa

VERSION = '1.0.0'
TARGETS = {
    'qbo': {'name': 'QuickBooks Online', 'ext': 'csv', 'mime': 'text/csv; charset=utf-8', 'kind': 'invoices'},
    'xero': {'name': 'Xero', 'ext': 'csv', 'mime': 'text/csv; charset=utf-8', 'kind': 'invoices'},
    'qbd': {'name': 'QuickBooks Desktop', 'ext': 'iif', 'mime': 'text/plain; charset=utf-8', 'kind': 'time'},
}
DATE_FORMATS = {'mdy': '%m/%d/%Y', 'dmy': '%d/%m/%Y', 'ymd': '%Y-%m-%d'}
DETAILS = ('ticket', 'month')
SETTING_DEFAULTS = {'invoice_prefix': 'HX-', 'next_number': 1001, 'due_days': 30, 'item': 'IT support', 'detail': 'ticket',
                    'date_format': 'mdy', 'xero_account': '200', 'xero_tax': 'Tax Exempt', 'qbd_nonbillable': False, 'employees': {}}
SETTINGS_ACTIONS = ('settings_save', 'customer_save')
QBO_MAX_INVOICES, QBO_MAX_ROWS = 100, 1000   # QuickBooks Online refuses larger import files
PREFIX = re.compile(r'[A-Za-z0-9 #._/-]{0,12}\Z')
CODE = re.compile(r'[A-Za-z0-9 ._()%/-]{1,40}\Z')
EMAIL = re.compile(r'[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{1,60}\Z')
QBO_COLUMNS = ['InvoiceNo', 'Customer', 'InvoiceDate', 'DueDate', 'Terms', 'Location', 'Memo', 'Item(Product/Service)', 'ItemDescription',
               'ItemQuantity', 'ItemRate', 'ItemAmount', 'Service Date']
XERO_COLUMNS = ['*ContactName', 'EmailAddress', 'POAddressLine1', 'POAddressLine2', 'POAddressLine3', 'POAddressLine4', 'POCity', 'PORegion',
                'POPostalCode', 'POCountry', '*InvoiceNumber', 'Reference', '*InvoiceDate', '*DueDate', 'Total', 'InventoryItemCode', '*Description',
                '*Quantity', '*UnitAmount', 'Discount', '*AccountCode', '*TaxType', 'TaxAmount', 'TrackingName1', 'TrackingOption1',
                'TrackingName2', 'TrackingOption2', 'Currency', 'BrandingTheme']
IIF_COLUMNS = ['DATE', 'JOB', 'EMP', 'ITEM', 'PITEM', 'DURATION', 'PROJ', 'NOTE', 'XFERTOPAYROLL', 'BILLINGSTATUS']
HISTORY = 200

SCHEMA = '''
CREATE TABLE IF NOT EXISTS acct_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS acct_customers(client INTEGER PRIMARY KEY, customer TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '',
  skip INTEGER NOT NULL DEFAULT 0, updated REAL, actor TEXT);
CREATE TABLE IF NOT EXISTS acct_exports(id INTEGER PRIMARY KEY, at REAL NOT NULL, actor TEXT NOT NULL, target TEXT NOT NULL, month TEXT NOT NULL,
  client INTEGER NOT NULL, customer TEXT NOT NULL, invoice TEXT NOT NULL DEFAULT '', billable_minutes INTEGER NOT NULL, amount INTEGER NOT NULL,
  lines INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS acct_exports_month ON acct_exports(month, target, client);
'''

Error = hxpsa.Error
need = hxpsa.need


def db(write=False):
    return _Store(write)


class _Store:
    """hxpsa.db() with the accounting tables in place."""
    def __init__(self, write):
        self.cm = hxpsa.db(write)

    def __enter__(self):
        c = self.cm.__enter__()
        for stmt in SCHEMA.strip().split(';'):
            if stmt.strip():
                c.execute(stmt)
        return c

    def __exit__(self, *exc):
        return self.cm.__exit__(*exc)


# ---------------------------------------------------------------- settings and customers

def settings(c):
    out = json.loads(json.dumps(SETTING_DEFAULTS))
    for r in c.execute('SELECT key, value FROM acct_settings'):
        if r['key'] in out:
            try:
                out[r['key']] = json.loads(r['value'])
            except ValueError:
                pass
    return out


def customers(c):
    return {r['client']: {'customer': r['customer'], 'email': r['email'], 'skip': bool(r['skip'])} for r in c.execute('SELECT * FROM acct_customers')}


def _name(v, limit, what, empty=False):
    v = hxpsa.text(v if v is not None else '', limit, what, empty=empty)
    need(not v or '"' not in v, what + ' cannot contain double quotes')
    return v


def _settings_fields(d, current):
    out = dict(current)
    if 'invoice_prefix' in d:
        v = d['invoice_prefix'] if isinstance(d['invoice_prefix'], str) else None
        need(v is not None and PREFIX.fullmatch(v), 'Invoice prefix: up to 12 letters, digits, spaces and # . _ / -')
        out['invoice_prefix'] = v
    if 'next_number' in d:
        out['next_number'] = int(hxpsa.number(d['next_number'], 1, 999999999, 'Next invoice number'))
    if 'due_days' in d:
        out['due_days'] = int(hxpsa.number(d['due_days'], 0, 365, 'Payment terms (days)'))
    if 'item' in d:
        out['item'] = _name(d['item'], 100, 'Product or service')
    if 'detail' in d:
        need(d['detail'] in DETAILS, 'Unknown invoice detail')
        out['detail'] = d['detail']
    if 'date_format' in d:
        need(d['date_format'] in DATE_FORMATS, 'Unknown date format')
        out['date_format'] = d['date_format']
    for k, what in (('xero_account', 'Xero account code'), ('xero_tax', 'Xero tax rate')):
        if k in d:
            v = d[k] if isinstance(d[k], str) else ''
            v = ' '.join(v.split())
            need(CODE.fullmatch(v), what + ': up to 40 letters, digits, spaces and . _ ( ) % / -')
            out[k] = v
    if 'qbd_nonbillable' in d:
        out['qbd_nonbillable'] = bool(d['qbd_nonbillable'])
    if 'employees' in d:
        e = d['employees']
        need(isinstance(e, dict) and len(e) <= 500, 'Employees must be a list of technician = employee pairs')
        clean = {}
        for k, v in e.items():
            k = hxpsa.text(k, 120, 'Technician')
            v = _name(v, 100, 'QuickBooks employee for ' + k, empty=True)
            if v:
                clean[k] = v
        out['employees'] = clean
    return out


def apply(action, d, actor, now=None):
    """The changes the page makes. Returns a dict for the page; raises Error with a message to show."""
    need(isinstance(d, dict), 'Invalid request')
    now = time.time() if now is None else now
    if action == 'settings_save':
        with db(write=True) as c:
            new = _settings_fields(d.get('settings') if isinstance(d.get('settings'), dict) else {}, settings(c))
            for k, v in new.items():
                c.execute('INSERT INTO acct_settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (k, json.dumps(v)))
        return {'ok': True, 'summary': 'Export settings saved'}
    if action == 'customer_save':
        client = d.get('client')
        names, _ = hxpsa._clients()
        need(type(client) is int and client in names, 'Unknown client')
        customer = _name(d.get('customer'), 100, 'Customer name', empty=True)
        email = hxpsa.text(d.get('email') or '', 254, 'E-mail', empty=True)
        need(not email or EMAIL.fullmatch(email), 'E-mail address is not valid')
        with db(write=True) as c:
            c.execute('INSERT INTO acct_customers(client, customer, email, skip, updated, actor) VALUES(?,?,?,?,?,?) ON CONFLICT(client) DO UPDATE SET '
                      'customer=excluded.customer, email=excluded.email, skip=excluded.skip, updated=excluded.updated, actor=excluded.actor',
                      (client, customer, email, 1 if d.get('skip') else 0, now, actor))
        return {'ok': True, 'summary': 'Saved for ' + names[client]['name']}
    if action == 'export':
        return export(d.get('target'), d.get('month'), d.get('clients'), actor, again=bool(d.get('again')), now=now)
    raise Error('Unknown action')


# ---------------------------------------------------------------- building invoices

def _hours(minutes):
    return round(minutes / 60, 4)


def _money(cents):
    return '%.2f' % (cents / 100)


def _qty(h):
    return ('%.4f' % h).rstrip('0').rstrip('.')


def _month_dates(month, st):
    y, m = map(int, month.split('-'))
    last = datetime.date(y, m, calendar.monthrange(y, m)[1])
    return last, last + datetime.timedelta(days=st['due_days'])


def _lines(cl, st, month):
    """The invoice lines of one client: dicts with description, quantity (hours), rate and amount (cents)."""
    rate = cl['rate']
    label = datetime.date(*map(int, month.split('-')), 1).strftime('%B %Y')
    if cl['contract_minutes']:
        h = _hours(cl['charged_minutes'])
        desc = '%s, %s: %s h beyond the %s h in the contract (%s h worked)' % (
            st['item'], label, _qty(h), _qty(_hours(cl['contract_minutes'])), _qty(_hours(cl['billable_minutes'])))
        return [{'description': desc, 'quantity': h, 'rate': rate, 'amount': int(round(h * rate)), 'date': None}]
    billable = [e for e in cl['entries'] if e['billable'] and e['rounded']]
    if st['detail'] == 'month' or not billable:
        h = _hours(cl['charged_minutes'])
        desc = '%s, %s (%d ticket%s)' % (st['item'], label, cl['tickets'], '' if cl['tickets'] == 1 else 's')
        return [{'description': desc, 'quantity': h, 'rate': rate, 'amount': int(round(h * rate)), 'date': None}]
    out, by = [], {}
    for e in billable:
        by.setdefault(e['ticket'], []).append(e)
    for tid, es in by.items():
        h = _hours(sum(e['rounded'] for e in es))
        ext = ' (%s)' % es[0]['external'] if es[0]['external'] else ''
        dev = ', ' + es[0]['device'] if es[0]['device'] else ''
        desc = 'Ticket #%d%s: %s%s' % (tid, ext, es[0]['subject'], dev)
        out.append({'description': desc[:400], 'quantity': h, 'rate': rate, 'amount': int(round(h * rate)), 'date': max(e['work_date'] for e in es)})
    return out


def preview(target, month, clients=None, now=None):
    """What an export of this month would hold, per client, and which clients were exported before."""
    need(target in TARGETS, 'Unknown export target')
    rep = hxpsa.billing(month, clients)
    with db() as c:
        st, cust = settings(c), customers(c)
        done = {}
        for r in c.execute('SELECT * FROM acct_exports WHERE month=? AND target=? ORDER BY id', (month, target)):
            done[r['client']] = dict(r)
    invoice_date, due = _month_dates(month, st)
    out = []
    for cl in rep['clients']:
        m = cust.get(cl['client'], {})
        row = {'client': cl['client'], 'name': cl['name'], 'customer': m.get('customer') or cl['name'], 'email': m.get('email', ''),
               'skip': bool(m.get('skip')), 'rate': cl['rate'], 'billable_minutes': cl['billable_minutes'], 'charged_minutes': cl['charged_minutes'],
               'contract_minutes': cl['contract_minutes'], 'amount': cl['amount'], 'tickets': cl['tickets']}
        if TARGETS[target]['kind'] == 'time':
            ents = [e for e in cl['entries'] if (e['billable'] and e['rounded']) or (st['qbd_nonbillable'] and not e['billable'])]
            row['activities'] = [{'date': e['work_date'], 'employee': st['employees'].get(e['author'], e['author']), 'minutes': e['rounded'] if e['billable'] else e['minutes'],
                                  'billable': bool(e['billable']), 'note': 'Ticket #%d: %s' % (e['ticket'], e['subject'])} for e in ents]
            row['lines'] = []
            row['total'] = 0
            has = bool(ents)
        else:
            row['lines'] = _lines(cl, st, month) if cl['charged_minutes'] and cl['rate'] else []
            row['total'] = sum(l['amount'] for l in row['lines'])
            has = row['total'] > 0
        prev = done.get(cl['client'])
        row['state'] = ('skipped' if row['skip'] else 'nothing' if not has else 'new' if not prev
                        else 'changed' if prev['billable_minutes'] != cl['billable_minutes'] else 'exported')
        row['exported'] = {'at': prev['at'], 'invoice': prev['invoice'], 'actor': prev['actor'].split(' @ ')[0]} if prev else None
        out.append(row)
    rows = sum(len(r['lines']) for r in out if r['state'] == 'new')
    return {'target': target, 'target_name': TARGETS[target]['name'], 'month': month, 'currency': rep['currency'], 'invoice_date': invoice_date.isoformat(),
            'due_date': due.isoformat(), 'clients': out, 'settings': st,
            'limits': {'invoices': QBO_MAX_INVOICES, 'rows': QBO_MAX_ROWS} if target == 'qbo' else None, 'new_rows': rows}


def _cell(v):
    return hxpsa._cell(v)


def _iif(v):
    # IIF fields are tab separated, one record per line: no tabs, line breaks or double quotes inside a field.
    return ' '.join(str(v).replace('"', "'").split())


def render(target, pv, chosen, numbers):
    """The file for the chosen client rows of a preview. numbers: client id -> invoice number."""
    st = pv['settings']
    fmt = DATE_FORMATS[st['date_format']]
    d = lambda iso: datetime.date.fromisoformat(iso).strftime(fmt)
    f = io.StringIO()
    if target == 'qbd':
        f.write('!TIMEACT\t' + '\t'.join(IIF_COLUMNS) + '\r\n')
        for r in chosen:
            for a in r['activities']:
                f.write('\t'.join(['TIMEACT', datetime.date.fromisoformat(a['date']).strftime('%m/%d/%Y'), _iif(r['customer']), _iif(a['employee']), _iif(st['item']), '',
                                   '%d:%02d' % divmod(a['minutes'], 60), '', _iif(a['note'])[:4000], 'N', '1' if a['billable'] else '0']) + '\r\n')
        return f.getvalue().encode()
    w = csv.writer(f, lineterminator='\r\n')
    memo = 'HyperX RMM time, ' + pv['month']
    if target == 'qbo':
        w.writerow(QBO_COLUMNS)
        for r in chosen:
            for l in r['lines']:
                w.writerow([_cell(x) for x in (numbers[r['client']], r['customer'], d(pv['invoice_date']), d(pv['due_date']), '', '', memo, st['item'],
                                                l['description'], _qty(l['quantity']), _money(l['rate']), _money(l['amount']), d(l['date']) if l['date'] else '')])
    else:
        w.writerow(XERO_COLUMNS)
        for r in chosen:
            for l in r['lines']:
                row = dict.fromkeys(XERO_COLUMNS, '')
                row.update({'*ContactName': r['customer'], 'EmailAddress': r['email'], '*InvoiceNumber': numbers[r['client']], 'Reference': memo,
                            '*InvoiceDate': d(pv['invoice_date']), '*DueDate': d(pv['due_date']), '*Description': l['description'],
                            '*Quantity': _qty(l['quantity']), '*UnitAmount': _money(l['rate']), '*AccountCode': st['xero_account'],
                            '*TaxType': st['xero_tax'], 'Currency': pv['currency']})
                w.writerow([_cell(row[k]) for k in XERO_COLUMNS])
    return f.getvalue().encode()


def export(target, month, clients, actor, again=False, now=None):
    """Make the file for the chosen clients (None: every client not exported yet) and record it. Returns the file
    name, MIME type and text, and what was exported."""
    now = time.time() if now is None else now
    need(clients is None or (isinstance(clients, list) and len(clients) <= 5000 and all(type(x) is int for x in clients)), 'Invalid client list')
    pv = preview(target, month)
    ok = ('new', 'changed', 'exported') if again else ('new', 'changed')
    rows = [r for r in pv['clients'] if r['state'] in ok and (clients is None or r['client'] in clients)]
    if clients is not None:
        for r in pv['clients']:
            if r['client'] in clients and r not in rows:
                need(r['state'] != 'exported', '%s was exported for %s already; tick "Export again" to make another file' % (r['name'], month))
    need(rows, 'Nothing to export for %s: no billable time left to export' % month)
    if target == 'qbo':
        need(len(rows) <= QBO_MAX_INVOICES and sum(len(r['lines']) for r in rows) <= QBO_MAX_ROWS,
             'QuickBooks Online imports up to %d invoices and %d rows at a time: pick fewer clients' % (QBO_MAX_INVOICES, QBO_MAX_ROWS))
    numbers = {}
    with db(write=True) as c:
        st = settings(c)
        n = st['next_number']
        for r in rows:
            if TARGETS[target]['kind'] == 'invoices':
                numbers[r['client']] = '%s%d' % (st['invoice_prefix'], n)
                n += 1
            else:
                numbers[r['client']] = ''
        if TARGETS[target]['kind'] == 'invoices':
            c.execute('INSERT INTO acct_settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', ('next_number', json.dumps(n)))
        for r in rows:
            c.execute('INSERT INTO acct_exports(at, actor, target, month, client, customer, invoice, billable_minutes, amount, lines) VALUES(?,?,?,?,?,?,?,?,?,?)',
                      (now, actor, target, month, r['client'], r['customer'], numbers[r['client']], r['billable_minutes'], r['total'],
                       len(r['lines']) or len(r.get('activities') or [])))
    raw = render(target, pv, rows, numbers)
    name = 'hyperx-%s-%s.%s' % ({'qbo': 'quickbooks-online', 'xero': 'xero', 'qbd': 'quickbooks-desktop'}[target], month, TARGETS[target]['ext'])
    return {'ok': True, 'file': name, 'mime': TARGETS[target]['mime'], 'content': raw.decode(), 'summary': '%d client%s exported to %s' % (
        len(rows), '' if len(rows) == 1 else 's', name), 'exported': [{'client': r['client'], 'invoice': numbers[r['client']]} for r in rows]}


def history(limit=HISTORY):
    with db() as c:
        return [dict(r, actor=r['actor'].split(' @ ')[0]) for r in c.execute('SELECT * FROM acct_exports ORDER BY id DESC LIMIT ?', (limit,))]


def snapshot(target='qbo', month=None):
    """Everything the Accounting export page shows."""
    month = month or time.strftime('%Y-%m')
    names, _ = hxpsa._clients()
    with db() as c:
        cust = customers(c)
    return {'version': VERSION, 'targets': [{'id': k, **v} for k, v in TARGETS.items()], 'preview': preview(target, month),
            'customers': [{'client': cid, 'name': cl['name'], **cust.get(cid, {'customer': '', 'email': '', 'skip': False})}
                          for cid, cl in sorted(names.items(), key=lambda x: x[1]['name'].lower())],
            'history': history()}


def main(argv):
    if argv[:1] == ['preview'] and len(argv) == 3:
        try:
            print(json.dumps(preview(argv[1], argv[2]), indent=1))
        except Error as e:
            print(e, file=sys.stderr)
            return 2
        return 0
    print(__doc__.split('Command line')[1].split('\n', 2)[2].rstrip())
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
