# Accounting export: QuickBooks and Xero

**Workspace › Accounting export** turns the billable time logged on tickets into files that your accounting product
imports: invoices for QuickBooks Online and Xero, and time activities for QuickBooks Desktop. Nothing has to be
connected: you make a file and import it. The amounts come from the [billing summary](PSA.md#billing-summary): billable
entries rounded up to the rounding step, the client's hourly rate (or the default rate), and contract hours.

HyperX RMM is licensed for non-commercial use. It adds up the hours and the rates you entered; your accounting product
issues the invoices.

## Making a file

1. Open **Accounting export**, choose the product (QuickBooks Online, Xero or QuickBooks Desktop) and the month. The
   page opens on last month.
2. The list shows each client with time that month: its invoice lines (or time activities), billable hours, contract
   hours, the invoice total and a status.
3. Tick the clients to export (every client that is ready is ticked) and press **Make … file**. The browser downloads
   the file, and the export is recorded.
4. Import it as shown under **Import it** on the page.

| Status | Meaning |
| --- | --- |
| Ready | Has something to bill and was not exported for this month and product |
| Changed since export | Exported, but time was added or removed since then. It is ticked again: export it and correct the earlier invoice |
| Exported | Already in a file for this month and product. Tick **Export again** to make another file |
| Nothing to bill | No billable time, a rate of 0, or all time inside the contract hours |
| Left out | Marked *Leave out* under Customers |

## What is in each file

| Product | File | One row is | Import from |
| --- | --- | --- | --- |
| QuickBooks Online | `hyperx-quickbooks-online-YYYY-MM.csv` | An invoice line; rows with the same `InvoiceNo` make one invoice | Settings › Import data › Invoices |
| Xero | `hyperx-xero-YYYY-MM.csv` | An invoice line, in the columns of Xero's sales invoice template; the invoices arrive as drafts | Business › Invoices › Import |
| QuickBooks Desktop | `hyperx-quickbooks-desktop-YYYY-MM.iif` | A time activity (`TIMEACT`) for the customer, employee and service item, marked billable | File › Utilities › Import › IIF Files |

**Invoices** (QuickBooks Online and Xero) are one per client and month, dated the last day of the month and due after
the payment terms. The lines are one per ticket (hours at the client's rate, the ticket number, external ticket,
subject and device) or, if you choose, one line for the month. A client with contract hours gets one line for the
hours past the contract. Invoice numbers come from the prefix and the next number under Export settings, and are
given out when a file is made (`HX-1001`, `HX-1002`, …).

**Time activities** (QuickBooks Desktop) are one per billable entry, with the rounded duration. Contract hours and
rates are not applied: QuickBooks bills the time with **Invoice for Time & Expenses** at its own rates. Non-billable
time can be included, marked not billable, for payroll.

QuickBooks Online imports up to 100 invoices and 1,000 rows per file; the page refuses a larger file, so tick fewer
clients and make several. Intuit does not offer invoice import on a company with sales tax turned on.

## Customers

The name of a client in the accounting product must match exactly, or the import creates a new customer (QuickBooks)
or contact (Xero). Under **Customers** set the name to use for each client; empty uses the HyperX RMM name. For a
QuickBooks Desktop job write `Customer:Job`. The invoice e-mail goes into the Xero file. Tick **Leave out** for
clients you never bill.

## Export settings

| Setting | Default | Used by |
| --- | --- | --- |
| Invoice number prefix, next invoice number | `HX-`, 1001 | QuickBooks Online, Xero |
| Payment terms (days) | 30 | QuickBooks Online, Xero |
| Dates in the file | MM/DD/YYYY | QuickBooks Online, Xero (choose the same format when importing) |
| Product or service | IT support | All: the QuickBooks product or service item, and the start of each Xero line |
| Invoice lines | One line per ticket | QuickBooks Online, Xero |
| Sales account code, tax rate | 200, Tax Exempt | Xero: must exist in your chart of accounts and tax rates |
| Non-billable time | Off | QuickBooks Desktop |
| Technicians and employees | The technician's user name | QuickBooks Desktop: `ann = Smith, Ann`, one per line |

## Who may use it

| What | Who |
| --- | --- |
| See the page | Like the billing summary: Administrators, Read-only users and custom roles without a client or device-group limit |
| Make a file | Those people, with the **Tickets and time** permission |
| Customers and export settings | **Settings** permission |

Every file made and every change is in the [audit log](AUDIT.md). The settings, customer names and export history are
kept in the tickets store (`/var/lib/hyperx-rmm/psa/psa.sqlite3`) and are in the nightly self-backup.

## Command line

```sh
sudo python3 /opt/hyperx-rmm/common/hxaccounting.py preview xero 2026-11   # the invoices of a month, as JSON; nothing is recorded
```
