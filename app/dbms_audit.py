"""DBMS audit guide: what is examined in HR, Sales, Purchasing and Stock data, and how.

Text only. The page in templates/dbms_audit.html shows it and dbms_tests.py runs the matching tests.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class SubActivity:
    name: str
    sources: str     # information and documents to request
    risk: str
    procedure: str   # what the auditor does, including the technique
    outcome: str     # what the working paper concludes


@dataclass(frozen=True)
class DataArea:
    key: str
    title: str
    meaning: str
    data_held: str
    extent: str      # how far this area can be audited with the app
    sample_file: str
    activities: tuple[SubActivity, ...]


MAIN_AREAS = (
    ("Access control and privileges", "Who can read or change the data?",
     "Privileged account listing, signed access review, role matrix, joiner and leaver list",
     "Compare accounts with approvals and job roles; look for shared, unowned, dormant and excessive access."),
    ("Change management", "Are database and program changes approved before they go live?",
     "Change register, approval emails or tickets, deployment log, emergency change list",
     "Compare approval and deployment times; confirm that the approver and deployer differ."),
    ("Audit trail and log monitoring", "Who changed what, when, and from which value to which value?",
     "Audit trail extract, log settings, log review register, office-hours and overtime policy",
     "Test completeness and gaps, filter changes outside office hours, and confirm that logs are reviewed."),
    ("Data integrity", "Is the stored data complete, accurate and supported by documents?",
     "Table extracts, data dictionary, source documents, reconciliation reports",
     "Recalculate, match and reconcile records; test gaps, duplicates, limits and before/after values."),
    ("Backup and recovery", "Can the data be restored after a failure or attack?",
     "Backup schedule, job log, restore test report, off-site copy record, recovery plan",
     "Check for missed or failed backups, then inspect evidence of a successful restore within the target time."),
)

DATA_AREAS = (
    DataArea(
        "hr", "HR and payroll",
        "An HR audit in a DBMS checks the employee and payroll tables. It asks whether every person, salary and "
        "status in the database is real, approved and changed by the right person.",
        "Employee master, salary and allowance, status, leave, payroll run and user access.",
        "The app tests every exported change for approval, timing, self-changes, changes after termination and large "
        "salary increases. It cannot confirm that an employee exists or judge performance or fairness; the auditor "
        "inspects signed forms and asks HR. Personal data must be masked before upload.",
        "dbms_trail_hr.csv",
        (
            SubActivity("Hiring and employee creation", "Offer letter, approved hiring form, employee master, audit trail",
                        "Ghost employee", "Match each new record to an approved hiring form (vouching).",
                        "Every new employee is supported, or unsupported records are listed."),
            SubActivity("Salary and allowance change", "HR letter, payroll change log, approval matrix, audit trail",
                        "Unauthorized pay", "Recalculate the change; test self-changes, self-approval and increases above 20 percent.",
                        "Approved changes are separated from exceptions and the value at risk is stated."),
            SubActivity("Resignation and termination", "Exit form, status history, account deactivation log",
                        "Leaver is still paid or still has access", "Event-order test for any change or login after termination.",
                        "Leavers closed on time, with late cases and days late."),
            SubActivity("Payroll run and payment", "Payroll register, bank payment file, bank statement, ledger posting",
                        "Wrong amount or wrong account", "Reconcile the payroll total to the bank statement and ledger.",
                        "Totals agree or the difference is explained."),
            SubActivity("Personal data access", "User access listing, role matrix, privacy notice",
                        "Personal data exposed", "Compare users who can read HR tables with their job roles.",
                        "Users with no need for access are listed for removal."),
        ),
    ),
    DataArea(
        "sales", "Sales",
        "A sales audit in a DBMS checks whether every sale was recorded once, at the right price, in the right period, "
        "and was not altered after posting.",
        "Customer master, price list, orders, deliveries, invoices, credit notes and receipts.",
        "The app tests every exported change for approval, timing, edits after posting, discounts above the limit, "
        "deleted invoices and numbering gaps. Delivery, customer existence and revenue recognition still need "
        "documents and confirmation.",
        "dbms_trail_sales.csv",
        (
            SubActivity("Customer and credit limit", "Customer form, credit approval, customer master changes",
                        "Fictitious customer or bad debt", "Match new customers and limit changes to approval.",
                        "Unapproved customers and limits are listed."),
            SubActivity("Order and pricing", "Customer order, price list, discount approval",
                        "Unauthorized discount", "Compare the price with the approved list; limit test above 10 percent.",
                        "Lost revenue is calculated for each exception."),
            SubActivity("Delivery and invoicing", "Delivery order, invoice, invoice number sequence",
                        "Missing, duplicate or early invoice", "Gap and duplicate test; trace deliveries to invoices.",
                        "Complete invoice population, or missing numbers explained."),
            SubActivity("Credit note and edits after posting", "Credit note, return record, audit trail",
                        "Sales reduced to hide theft", "Event-order test for changes or deletions after posting.",
                        "Each edit is supported by an approved credit note, or is an exception."),
            SubActivity("Receipt", "Official receipt, bank statement, receivables ledger",
                        "Money received but not recorded", "Match receipts to the bank statement by date and amount.",
                        "Unmatched receipts and unapplied cash are listed."),
        ),
    ),
    DataArea(
        "purchasing", "Purchasing in an audit firm",
        "An audit firm buys services and tools more than goods: audit software, outside specialists, confirmation and "
        "courier services, training and laptops. The audit checks value for money, approval and the firm's independence "
        "from its suppliers.",
        "Supplier master, purchase requests, orders, service acceptance, supplier invoices and payments.",
        "The app tests every exported change for approval, timing, three-way match, split orders, payment soon after a "
        "payment-detail change, and suppliers marked as audit clients. Quality of service and whether independence is "
        "really threatened need a partner's judgment.",
        "dbms_trail_purchasing.csv",
        (
            SubActivity("Supplier selection and independence", "Quotation, supplier form, audit client list, independence declaration",
                        "Supplier is also an audit client", "Match the supplier master to the audit client list.",
                        "Related suppliers have a documented independence review."),
            SubActivity("Audit software and licences", "Licence agreement, purchase order, user count, renewal date",
                        "Unused, expired or unlicensed software", "Compare licences paid for with active users.",
                        "Licence cost is supported and unused licences are listed."),
            SubActivity("Outside specialists and subcontractors", "Engagement letter, time record, confidentiality agreement, report received",
                        "Payment for work not done; client data exposed", "Match order, accepted work and invoice (three-way match).",
                        "Work was received before payment and confidentiality was agreed."),
            SubActivity("Laptops, training and office costs", "Purchase request, receipt note, attendance record, asset register",
                        "Personal purchase or split order", "Add up orders by supplier within three days and compare with the approval limit.",
                        "Orders follow the approval limit; assets are in the register."),
            SubActivity("Invoice and payment", "Supplier invoice, payment voucher, bank statement, payment-detail change form",
                        "Duplicate or diverted payment", "Match invoice, voucher and bank statement; test payment within seven days of a detail change.",
                        "Each payment reaches the approved supplier once."),
        ),
    ),
    DataArea(
        "stock", "Stock",
        "A stock audit in a DBMS checks whether the quantity and value in the database follow from real receipts, issues "
        "and counts.",
        "Item master, opening balance, receipts, issues, transfers, adjustments, counts and unit cost.",
        "The app recalculates every exported movement and tests negative balances, large adjustments, approval and timing. "
        "It cannot see the physical stock; the auditor must attend a count and check condition and value.",
        "dbms_trail_stock.csv",
        (
            SubActivity("Receiving", "Goods received note, purchase order, stock movement record",
                        "Stock recorded but not received", "Recalculate opening balance plus receipts; vouch to the receipt note.",
                        "Receipts are supported and correctly added."),
            SubActivity("Issue and delivery", "Delivery order, issue slip, stock movement record",
                        "Stock leaves without a sale", "Match issues to delivery orders; test negative balances.",
                        "Issues are supported and no balance is below zero."),
            SubActivity("Adjustment and write-off", "Count sheet, adjustment form, approval",
                        "Theft hidden by an adjustment", "Recalculate the adjustment and test changes above 10 percent.",
                        "Large adjustments are supported and independently approved."),
            SubActivity("Physical count", "Count plan, signed count sheets, stock listing at count date",
                        "Database quantity does not exist", "Observe the count; test list-to-floor and floor-to-list samples.",
                        "Count differences are listed and corrected."),
            SubActivity("Costing and valuation", "Supplier invoice, cost method policy, ageing report",
                        "Stock overvalued", "Reperform unit cost and compare with the expected selling price.",
                        "Value is supported; slow or damaged items are identified."),
        ),
    ),
)

AUDIT_FLOW = (
    ("1. Plan", "Agree the objective, period, tables and data areas. Understand the business process first."),
    ("2. Assess risk", "List what could go wrong in each data area and rank it by impact and likelihood."),
    ("3. Request", "Ask for the documents and extracts in the request list. Record who extracted them and how."),
    ("4. Check the data", "Agree row counts and totals to the source. Do not test data that may be incomplete."),
    ("5. Test", "Run the tests on this page, then trace each flagged row to its source document."),
    ("6. Conclude", "Record the criterion, evidence, conclusion and rationale for each procedure in My Drafts."),
    ("7. Report", "Submit for independent partner review. Only an approved report may be exported."),
    ("8. Follow up", "Check later that management fixed the cause and that the exception does not repeat."),
)

COMPARISON = (
    ("Question answered", "Are the database and its controls reliable and secure?",
     "Do the financial statements give a true and fair view?"),
    ("What is examined", "Accounts, privileges, audit trail, changes, table data, backups",
     "Balances, transactions, disclosures, accounting estimates"),
    ("Typical evidence", "User listing, audit trail extract, change register, backup log, restore report",
     "Bank statement, invoice, receipt, contract, confirmation, ledger"),
    ("Typical criteria", "Entity IT policy, COBIT 2019, ISO/IEC 27001, NIST SP 800-53, ISACA ITAF",
     "MFRS or MPERS, Companies Act 2016, approved auditing standards (ISA)"),
    ("Techniques", "Access comparison, log analysis, data queries, restore test",
     "Vouching, tracing, confirmation, recalculation, analytical procedures"),
    ("Who performs it", "Information systems auditor, internal or external",
     "Approved company auditor for a statutory audit"),
    ("Result", "Control findings, risk ratings and recommendations", "Audit opinion on the financial statements"),
    ("How they connect", "Weak database controls reduce trust in system reports",
     "The financial auditor then tests more transactions and documents directly"),
)

CAATS = (
    ("Audit software and data queries", "Based on exported data", "Screens every row for gaps, duplicates, limits and dates.",
     "Used here: fixed-rule tests on uploaded CSV files"),
    ("Test data", "Based on program logic", "Enters valid and invalid records to see whether the system accepts them.",
     "Plan with the client in a test copy, never in production"),
    ("Parallel simulation", "Based on recalculation", "Reprocesses real data with the auditor's own rules and compares results.",
     "Used here: stock balance and value-history recalculation"),
    ("Integrated test facility", "Based on a dummy entity", "Runs fictitious records through the live process and removes them.",
     "Not built: it would touch a live system"),
    ("Embedded audit module", "Based on continuous monitoring", "Flags unusual events when they happen.",
     "Not built: the app reads exported records only"),
)

SDLC_PHASES = (
    ("Plan and requirements", "Was the change needed and approved by the business owner?", "Approved request, requirement document"),
    ("Design", "Are access, validation, audit trail and backup designed in?", "Design document, data dictionary, security review"),
    ("Build", "Was the code reviewed by someone else?", "Code review record, version history"),
    ("Test", "Were results and user acceptance recorded before release?", "Test results, signed user acceptance"),
    ("Deploy", "Was release approved, and was data migrated completely?", "Release approval, migration reconciliation, rollback plan"),
    ("Maintain", "Are later changes and emergency fixes controlled?", "Change register, incident log, review of emergency access"),
)

DUMMY_DATA = (
    ("Normal record", "Approved change during office hours with a document reference", "No flag"),
    ("Wrong time", "Change at 21:40 or on a Saturday", "Flag for office hours"),
    ("No approval or self-approval", "Approver is blank or the same as the preparer", "Flag for approval"),
    ("Missing log entry", "Event number jumps from 1006 to 1008", "Flag for audit trail completeness"),
    ("Unlogged change", "Old value differs from the last recorded value", "Flag for value continuity"),
    ("Direct database change", "Source is DIRECT_SQL instead of APP", "Flag for application bypass"),
    ("Boundary value", "Exactly 10 percent discount or exactly 17:30", "No flag: the limit itself is allowed"),
    ("Area-specific error", "Leaver still changed, deleted invoice, split order, negative stock", "Flag for that area only"),
)

PRESENTATION = (
    ("Who we are", "Introduce SAPS, the engagement partner and the proposed DBMS auditor."),
    ("Our experience", "State only real, provable experience: similar systems audited, team qualifications and references the client may contact."),
    ("Why audit the database", "Accounting reports are only as reliable as the data behind them. Show one risk each for HR, sales, purchasing and stock."),
    ("Scope", "Five main areas: access, change, audit trail, data integrity, and backup and recovery."),
    ("Method and tools", "Read-only extracts, fixed-rule tests, document tracing and partner review. Data stays on the firm's computer."),
    ("What we need from you", "Show the request list below, a contact person and a delivery date."),
    ("Timeline, report and fee", "Plan, fieldwork, draft report, management response and final report. Agree the fee in writing."),
    ("Next step: appointment", "Independence check, signed engagement letter, confidentiality agreement and access approval."),
)

APPOINTMENT = (
    "Check independence and conflicts of interest before accepting.",
    "Sign an engagement letter that states objective, scope, period, responsibilities, fee and report date.",
    "Sign a confidentiality agreement and agree how data is masked, stored, returned and deleted.",
    "Obtain written approval from the data owner for read-only extracts. Do not ask for an administrator password.",
)

REQUEST_LIST = (
    ("Bank statement", "Proves that money moved", "Payment and receipt tables: date, amount, reference"),
    ("Sales invoice and delivery order", "Proves a sale and delivery", "Invoice and stock issue tables: number, date, total, quantity"),
    ("Official receipt", "Proves a customer paid", "Receipt table: number, date, amount, invoice matched"),
    ("Purchase order, receipt note and supplier invoice", "Proves a purchase was approved and received",
     "Order, receipt and payables tables: quantity, price, supplier"),
    ("Payroll register and HR letters", "Proves pay and status changes", "Employee and payroll tables: salary, status, effective date"),
    ("Stock count sheet and adjustment form", "Proves quantity", "Stock table: item, balance, adjustment"),
    ("Journal voucher and general ledger", "Proves postings to the accounts", "Ledger table: entry, account, amount, user, date"),
    ("Audit trail extract", "Shows who changed a record, when, and both values", "Audit trail table: all columns used by the tests"),
    ("User and role listing", "Shows who can change data", "User, role and permission tables"),
    ("Backup log and restore report", "Shows that data can be recovered", "Backup job history"),
)

# Backup and recovery is one of the five main areas; it is shown as its own section because the
# same backups protect HR, sales, purchasing and stock data.
BACKUP_RECOVERY = (
    SubActivity("Backup policy and schedule", "Backup policy, schedule, list of databases covered, retention period",
                "A database is not backed up at all", "Compare the databases in use with the backup schedule (inspection).",
                "Every production database is on the schedule with a stated frequency and retention."),
    SubActivity("Backup job monitoring", "Backup job log for the period, failure alerts, follow-up tickets",
                "A failed backup goes unnoticed", "Gap test on job dates and results; trace each failure to a ticket.",
                "Each day has a successful backup, or the missed days are listed."),
    SubActivity("Backup protection and off-site copy", "Encryption setting, off-site or cloud copy record, media access list",
                "Backups are stolen, altered or lost in the same incident", "Inspect encryption and off-site copy evidence; compare media access with roles.",
                "Backups are encrypted, kept away from the server and readable only by authorized staff."),
    SubActivity("Restore testing", "Restore test report, row counts or hashes before and after, sign-off",
                "Backups cannot be restored when needed", "Ageing test on restore dates; reperform the count or hash comparison.",
                "A successful restore is proven at least once each quarter."),
    SubActivity("Recovery plan (RTO and RPO)", "Disaster recovery plan, recovery time and data-loss targets, test minutes",
                "The business cannot operate after a failure", "Compare the tested recovery time and data loss with the targets.",
                "Targets are approved, tested and met, or the gap is reported."),
)

# Techniques used across the areas and the risk each one answers.
TECHNIQUES = (
    ("Inquiry and walkthrough", "The auditor misunderstands the process", "All areas: understand the flow before testing"),
    ("Inspection of documents", "Records have no real support", "Hiring forms, invoices, orders, count sheets, restore reports"),
    ("Vouching (record to document)", "Fictitious records: ghost employee, fake sale or supplier", "HR hiring, sales invoices, purchase receipts"),
    ("Tracing (document to record)", "Real transactions are not recorded", "Deliveries to invoices, receipts to bank, goods received to stock"),
    ("Recalculation and reperformance", "Wrong amounts or balances", "Salary changes, discounts, stock balances, restore counts"),
    ("Gap and duplicate test", "Missing or repeated records or log entries", "Invoice numbers, event numbers, daily backups"),
    ("Date and time filter", "Changes made without supervision", "Changes outside office hours, payment after detail change"),
    ("Field comparison", "No segregation of duties", "Preparer versus approver, deployer versus approver"),
    ("Ageing analysis", "Controls not performed on time", "Dormant accounts, log reviews, restore tests"),
    ("Observation", "Database quantity does not exist", "Stock count, server room, backup media"),
)

# The 18 topics requested for this assignment and where the page answers each one.
TOPIC_MAP = (
    ("1", "Type of data audited and documents required", "area-hr"),
    ("2", "When information changed, within office hours", "run-tests"),
    ("3", "Audit trail implemented", "main-areas"),
    ("4", "What an HR audit is and how far it can be implemented", "area-hr"),
    ("5", "DBMS audit process implemented", "flow"),
    ("6", "Presenting to an AutoCount user and appointing the DBMS auditor", "engagement"),
    ("7", "Differences between DBMS and financial audit", "comparison"),
    ("8", "CAATs and what they are based on", "caats"),
    ("9", "SDLC audit", "sdlc"),
    ("10", "Dummy data to evaluate", "dummy-data"),
    ("11", "Information required to audit", "request-list"),
    ("12", "Simplified audit flow", "flow"),
    ("13", "Techniques used and risks", "techniques"),
    ("14", "What each area examines, with its own procedure, process and outcome", "area-sales"),
    ("15", "Purchasing examined for an audit firm", "area-purchasing"),
    ("16", "Sources of information for each sub-activity", "area-stock"),
    ("17", "Backup and recovery", "backup-recovery"),
    ("18", "Five main areas of a DBMS audit", "main-areas"),
)
