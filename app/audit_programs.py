"""Department audit programmes: what is audited, which evidence is required, and decision rules.

One programme exists for each audit focus. The same data drives the server-side decision checks,
the Audit Coverage page and the role manuals, so the rules shown to users are the rules enforced.
Standards are cited at topic level; the auditor confirms applicability and the exact edition.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class EvidenceItem:
    key: str
    label: str
    purpose: str


@dataclass(frozen=True)
class AuditedRole:
    role: str
    tested: str


@dataclass(frozen=True)
class AuditProgram:
    focus: str
    department: str
    objective: str
    roles_audited: tuple[AuditedRole, ...]
    assertions: tuple[str, ...]
    core_evidence: tuple[EvidenceItem, ...]
    supplementary_evidence: tuple[EvidenceItem, ...]
    accepted_criteria: tuple[str, ...]
    standard_references: tuple[str, ...]
    segregation_conflicts: tuple[str, ...]
    evidence_pack: tuple[str, ...]
    # Training answer key: what a complete test of the synthetic evidence pack should find.
    expected_findings: tuple[str, ...] = ()

    @property
    def evidence_keys(self) -> set[str]:
        return {item.key for item in self.core_evidence + self.supplementary_evidence}


# Minimum corroboration for a "no exception" conclusion: evidence from at least two separate records.
MIN_NO_EXCEPTION_DOCUMENTS = 2

DECISION_RULES = (
    ("no_exception", "No exception identified",
     "Every core evidence item is obtained, at least two separate evidence documents from the same "
     "engagement are linked, the criterion source is accepted for the department, and the work performed "
     "shows the expected condition was met for the whole population or the documented sample."),
    ("exception", "Exception identified",
     "At least one core evidence item and one linked evidence document show that the condition differs "
     "from the criterion. Record the affected item, the cause if known, and the recommendation."),
    ("insufficient_evidence", "Insufficient evidence",
     "A core record is missing, unreliable or incomplete. Describe the limitation and the follow-up "
     "request. Do not conclude that the control works or fails until the evidence is obtained."),
)

PROGRAMS: dict[str, AuditProgram] = {
    "hr": AuditProgram(
        focus="hr",
        department="Human Resources",
        objective="Confirm that system and payroll access follows approved joiner, mover and leaver events, "
                  "that payroll changes are authorized, and that personnel data is protected.",
        roles_audited=(
            AuditedRole("HR officer (joiners and leavers)", "Raises approved joiner, transfer and exit records on time."),
            AuditedRole("HR manager (approver)", "Approves hires, transfers, exits and salary changes; is not the preparer."),
            AuditedRole("Payroll administrator", "Changes payroll master data only from approved HR records; cannot approve own changes."),
            AuditedRole("System / access administrator", "Creates, changes and disables accounts only from approved HR requests."),
            AuditedRole("Line manager (recertifier)", "Recertifies team access each period and requests removal of excess rights."),
        ),
        assertions=(
            "Leaver access is removed by the policy deadline (timeliness).",
            "New and changed access matches an approved request (authorization).",
            "Payroll master changes trace to approved HR records (occurrence, accuracy).",
            "Access is recertified each period (ongoing monitoring).",
            "Personnel data access is limited to authorized users (confidentiality).",
        ),
        core_evidence=(
            EvidenceItem("hr_population", "HR joiner, mover and leaver register for the period",
                         "Defines the complete population of HR events to test."),
            EvidenceItem("access_listing", "System or payroll user access listing at period end",
                         "Shows who actually holds access and which rights."),
            EvidenceItem("access_change_log", "Account creation, change and deactivation log",
                         "Shows when access was granted or removed, to compare with HR dates."),
            EvidenceItem("hr_policy", "Approved onboarding, offboarding and access policy",
                         "Provides the criterion, such as the removal deadline."),
        ),
        supplementary_evidence=(
            EvidenceItem("payroll_change_log", "Payroll master-data change report with approvals",
                         "Traces salary and bank-detail changes to approved HR forms."),
            EvidenceItem("access_recertification", "Signed periodic access recertification",
                         "Shows the line manager reviewed access during the period."),
            EvidenceItem("exception_approval", "Approved access exceptions", "Explains any retained access."),
        ),
        accepted_criteria=(
            "Entity policy or procedure", "ISO/IEC 27001:2022", "NIST SP 800-53 Rev. 5", "COBIT 2019",
            "Malaysian legislation (e.g. PDPA 2010, Employment Act 1955)", "ISACA ITAF 5th Edition",
            "Other approved engagement criteria",
        ),
        standard_references=(
            "Entity offboarding and access policy (the primary criterion for deadlines).",
            "ISO/IEC 27001:2022 Annex A 5.18 Access rights and 6.5 Responsibilities after termination or change of employment.",
            "NIST SP 800-53 Rev. 5 AC-2 Account Management, PS-4 Personnel Termination and PS-5 Personnel Transfer.",
            "COBIT 2019 APO07 Managed Human Resources and DSS05 Managed Security Services.",
            "Personal Data Protection Act 2010 (Malaysia) for protecting personnel data.",
            "ISA 500 Audit Evidence and ISA 530 Audit Sampling for evidence and sample design.",
        ),
        segregation_conflicts=(
            "The same person prepares and approves a payroll change.",
            "An HR officer can also create or enable system accounts.",
            "A payroll administrator can change their own salary or bank details.",
        ),
        evidence_pack=(
            "demo_hr_leaver_audit.txt", "hr_ev_leaver_register.csv", "hr_ev_access_listing.csv",
            "hr_ev_deactivation_log.csv", "hr_ev_offboarding_policy.txt", "hr_ev_payroll_change_log.csv",
            "hr_ev_access_recertification.txt",
        ),
        expected_findings=(
            "EMP-DEMO-07 left on 15 Sep but payroll access is still enabled on 30 Sep, with a login on 19 Sep and no deactivation record (exception: timeliness).",
            "EMP-DEMO-09 left on 22 Sep and was disabled at 09:15 on 23 Sep, after the end-of-day deadline (exception: timeliness).",
            "EMP-DEMO-08 was disabled at 17:40 on the last working day (no exception).",
            "Mover EMP-DEMO-12 still holds the CRM sales role on 30 Sep, more than 3 working days after the 8 Sep transfer (exception: excess access).",
            "JOIN-DEMO-04 was raised and approved by the same HR officer (exception: segregation of duties).",
            "PAY-DEMO-53: EMP-DEMO-12 prepared and approved their own allowance increase (exception: segregation of duties).",
            "The Q3 recertification excludes payroll users (insufficient evidence for payroll recertification; request the payroll recertification).",
        ),
    ),
    "sales": AuditProgram(
        focus="sales",
        department="Sales",
        objective="Confirm that recorded sales occurred, all eligible sales were recorded, amounts are accurate, "
                  "revenue is in the right period and credit notes are authorized.",
        roles_audited=(
            AuditedRole("Sales executive", "Raises orders at approved prices; cannot approve own discounts or credit notes."),
            AuditedRole("Credit controller", "Approves credit limits before orders are accepted."),
            AuditedRole("Warehouse / dispatch clerk", "Records dispatch with dated, customer-acknowledged delivery notes."),
            AuditedRole("Billing clerk", "Invoices only dispatched or accepted orders at approved prices."),
            AuditedRole("Sales manager", "Approves price overrides, returns and credit notes independently."),
        ),
        assertions=(
            "Occurrence: each recorded sale is supported by an order and evidence of delivery or acceptance.",
            "Completeness: each dispatch or completed service is invoiced and recorded.",
            "Accuracy: invoices use approved prices, quantities and tax.",
            "Cutoff: revenue is recorded in the period control transfers or the service is performed.",
            "Authorization: credit notes and returns are approved by someone other than the preparer.",
        ),
        core_evidence=(
            EvidenceItem("customer_order", "Customer order, contract or agreed price terms",
                         "Shows the customer agreed to buy at that price."),
            EvidenceItem("delivery_evidence", "Dispatch note or service acceptance with date",
                         "Shows when control passed or the service was performed."),
            EvidenceItem("sales_invoice", "Sales invoice", "Shows the amount billed, tax and date."),
            EvidenceItem("sales_ledger", "Sales ledger or receivables posting for the period",
                         "Shows the amount and date recorded in the accounts."),
        ),
        supplementary_evidence=(
            EvidenceItem("credit_notes", "Credit notes and returns after period end with approvals",
                         "Identifies reversed or overstated sales."),
            EvidenceItem("price_list", "Approved price list or discount authority", "Criterion for price accuracy."),
            EvidenceItem("dispatch_register", "Full dispatch register for the cutoff window",
                         "Population for completeness and cutoff testing."),
        ),
        accepted_criteria=(
            "Entity policy or procedure", "Malaysia Approved Standards on Auditing (ISA)",
            "MASB approved accounting standards (MFRS / MPERS)", "COBIT 2019", "ISACA ITAF 5th Edition",
            "Other approved engagement criteria",
        ),
        standard_references=(
            "MFRS 15 Revenue from Contracts with Customers (or the MPERS revenue section) for recognition timing.",
            "ISA 315 (Revised 2019) to identify revenue risks; ISA 240 presumes a fraud risk in revenue recognition.",
            "ISA 330 responses to assessed risks; ISA 500 Audit Evidence; ISA 505 External Confirmations for receivables.",
            "ISA 530 Audit Sampling and ISA 230 Audit Documentation.",
            "Entity credit, pricing and credit-note approval policy.",
        ),
        segregation_conflicts=(
            "The sales executive who raises an order also approves its credit note.",
            "The billing clerk can change customer prices or credit limits.",
            "The person who records dispatch also posts the sales invoice.",
        ),
        evidence_pack=(
            "demo_sales_audit.txt", "sales_ev_customer_orders.csv", "sales_ev_dispatch_register.csv",
            "sales_ev_invoice_register.csv", "sales_ev_sales_ledger.csv", "sales_ev_credit_notes.csv",
            "sales_ev_pricing_policy.txt",
        ),
        expected_findings=(
            "SALE-DEMO-18 was invoiced and posted on 31 Oct but dispatched on 2 Nov (exception: cutoff; revenue recorded early).",
            "CN-DEMO-07 reverses SALE-DEMO-18 in full with no reason or approval (exception: authorization).",
            "SHIP-DEMO-23 was dispatched on 30 Oct but invoiced on 3 Nov and is absent from the October ledger (exception: completeness and cutoff).",
            "SO-DEMO-25 has a 10 percent discount approved by a sales executive, no recorded credit check, and an invoice raised by a sales executive (exceptions: authorization and segregation).",
            "SALE-DEMO-16 agrees from order to dispatch, invoice and ledger; CN-DEMO-08 has a reason and manager approval (no exception).",
        ),
    ),
    "purchases": AuditProgram(
        focus="purchases",
        department="Purchasing",
        objective="Confirm that recorded purchases were ordered, approved and received, are accurately recorded "
                  "in the right period, and that payables are complete.",
        roles_audited=(
            AuditedRole("Requisitioner", "Raises purchase requests within budget; cannot approve own request."),
            AuditedRole("Purchasing officer", "Issues orders to approved suppliers within delegated authority."),
            AuditedRole("Store / receiving clerk", "Records goods received with dated receiving notes."),
            AuditedRole("Accounts payable clerk", "Posts invoices only after a three-way match; cannot add suppliers."),
            AuditedRole("Finance manager", "Approves payments and supplier master changes independently."),
        ),
        assertions=(
            "Occurrence: each recorded purchase has an approved order and evidence of receipt.",
            "Completeness: goods received before period end are recorded as payables.",
            "Accuracy: invoice price and quantity agree to the order and receipt (three-way match).",
            "Cutoff: purchases are recorded in the period goods or services were received.",
            "Authorization: orders, supplier changes and payments follow delegated authority.",
        ),
        core_evidence=(
            EvidenceItem("purchase_order", "Approved purchase order", "Shows the purchase was authorized."),
            EvidenceItem("goods_receipt", "Goods received note or service acceptance",
                         "Shows what was received and when."),
            EvidenceItem("supplier_invoice", "Supplier invoice", "Shows the amount billed and invoice date."),
            EvidenceItem("payables_ledger", "Payables ledger posting for the period",
                         "Shows the amount and date recorded."),
        ),
        supplementary_evidence=(
            EvidenceItem("receiving_register", "Full receiving register for the cutoff window",
                         "Population for completeness and cutoff testing."),
            EvidenceItem("supplier_master_log", "Supplier master-data change log with approvals",
                         "Detects unauthorized or fictitious suppliers."),
            EvidenceItem("supplier_statement", "Supplier statement or confirmation", "Corroborates the balance."),
            EvidenceItem("authority_matrix", "Delegation of authority matrix", "Criterion for approval limits."),
        ),
        accepted_criteria=(
            "Entity policy or procedure", "Malaysia Approved Standards on Auditing (ISA)",
            "MASB approved accounting standards (MFRS / MPERS)", "COBIT 2019", "ISACA ITAF 5th Edition",
            "Other approved engagement criteria",
        ),
        standard_references=(
            "Entity procurement policy and delegation of authority (the primary approval criterion).",
            "ISA 315 (Revised 2019) and ISA 330 for the risk of understated payables and cutoff errors.",
            "ISA 500 Audit Evidence; ISA 505 External Confirmations for supplier balances.",
            "ISA 530 Audit Sampling and ISA 230 Audit Documentation.",
            "MFRS / MPERS recognition of liabilities when goods or services are received.",
        ),
        segregation_conflicts=(
            "The requisitioner approves their own purchase order.",
            "The accounts payable clerk can create or change supplier bank details.",
            "The receiving clerk also posts the supplier invoice.",
        ),
        evidence_pack=(
            "demo_purchases_audit.txt", "pur_ev_purchase_orders.csv", "pur_ev_goods_received.csv",
            "pur_ev_supplier_invoices.csv", "pur_ev_payables_ledger.csv", "pur_ev_supplier_master_log.csv",
            "pur_ev_authority_matrix.txt",
        ),
        expected_findings=(
            "PUR-DEMO-31 (MYR 4,800) was posted with an approved order and invoice but no goods received note (exception or insufficient evidence: occurrence).",
            "PO-DEMO-44 was raised and approved by the same purchasing officer and exceeds the MYR 5,000 finance manager limit (exception: authorization).",
            "PUR-DEMO-44 is billed at MYR 5,400 against an order of MYR 5,100, a difference above 2 percent with no approval (exception: accuracy).",
            "GR-DEMO-42 goods were received on 31 Oct but the invoice was posted on 4 Nov (exception: completeness and cutoff).",
            "Fictional Supplier Three was created by an accounts payable clerk with no approval (exception: supplier master control).",
            "GR-DEMO-45 received on 3 Nov belongs to November; SUP-DEMO-12 was approved by the finance manager (no exception).",
        ),
    ),
    "dbms": AuditProgram(
        focus="dbms",
        department="IT - Database management (DBMS)",
        objective="Confirm that database privileges are approved and reviewed, changes are authorized before "
                  "deployment, activity is logged and reviewed, and data can be restored.",
        roles_audited=(
            AuditedRole("Database administrator (DBA)", "Holds privileged access only with approval; activity is logged and reviewed by someone else."),
            AuditedRole("Application service account owner", "Service accounts have a named owner and least privilege."),
            AuditedRole("Change approver (CAB)", "Approves schema and configuration changes before deployment."),
            AuditedRole("Security / log reviewer", "Reviews database audit logs on the policy schedule."),
            AuditedRole("Backup operator", "Runs backups and documents periodic restore tests."),
        ),
        assertions=(
            "Privileged access is approved, limited and reviewed periodically.",
            "Schema and configuration changes are approved before deployment.",
            "Database activity is logged and the logs are reviewed on schedule.",
            "HR, sales, purchasing and stock data changes are approved, supported, made in working hours and fully traced.",
            "Backups succeed and restores are tested and documented.",
        ),
        core_evidence=(
            EvidenceItem("privileged_listing", "Privileged and service account listing",
                         "Shows who holds DBA or elevated rights."),
            EvidenceItem("access_review", "Signed periodic access review", "Shows privileges were reviewed."),
            EvidenceItem("db_change_register", "Database change register with approval and deployment times",
                         "Shows approval came before deployment."),
            EvidenceItem("log_review_register", "Audit log review register", "Shows logs were reviewed on schedule."),
            EvidenceItem("data_audit_trail", "Audit trail extract for each data area in scope",
                         "Shows who changed HR, sales, purchasing or stock data, when, and the before and after values."),
            EvidenceItem("backup_restore_log", "Backup job log and restore test record",
                         "Shows recoverability was tested."),
        ),
        supplementary_evidence=(
            EvidenceItem("source_documents", "Source documents for sampled changes",
                         "Supports a database record: HR letter, invoice, receipt, bank statement or count sheet."),
            EvidenceItem("db_security_policy", "Database security and change policy", "Provides the criteria."),
        ),
        accepted_criteria=(
            "Entity policy or procedure", "ISO/IEC 27001:2022", "NIST SP 800-53 Rev. 5", "COBIT 2019",
            "ISACA ITAF 5th Edition", "Other approved engagement criteria",
        ),
        standard_references=(
            "ISO/IEC 27001:2022 Annex A 8.2 Privileged access rights, 8.15 Logging, 8.13 Information backup and 8.32 Change management.",
            "NIST SP 800-53 Rev. 5 AC-6 Least Privilege, AU-6 Audit Record Review, CM-3 Configuration Change Control, CP-9 System Backup.",
            "COBIT 2019 DSS05 Managed Security Services, BAI06 Managed IT Changes, DSS04 Managed Continuity.",
            "ISACA ITAF for IT audit planning, evidence and reporting.",
        ),
        segregation_conflicts=(
            "The DBA reviews their own activity log.",
            "The person deploying a schema change also approves it.",
            "Application developers hold production DBA rights.",
        ),
        evidence_pack=(
            "demo_dbms_audit.txt", "demo_dbms_change_audit.txt", "dbms_ev_privileged_accounts.csv",
            "dbms_ev_access_review.txt", "dbms_ev_change_register.csv", "dbms_ev_log_review_register.csv",
            "dbms_ev_backup_restore_log.csv", "dbms_trail_hr.csv", "dbms_trail_sales.csv",
            "dbms_trail_purchasing.csv", "dbms_trail_stock.csv",
        ),
        expected_findings=(
            "DEMO-DBA-07 holds db_owner with no approval reference and the Q3 access review AR-DEMO-03 is still pending (exception).",
            "svc_demo_report has db_owner rights with no named owner or approval (exception: least privilege).",
            "Developer DEV-DEMO-5 holds production db_owner rights (exception: segregation of duties).",
            "CHG-DEMO-41 was deployed at 09:00 before its 14:00 approval with no emergency reference (exception: change control).",
            "CHG-DEMO-43 was approved and deployed by DEMO-DBA-07 (exception: self-approval). CHG-DEMO-12 was approved before deployment (no exception).",
            "No log review is recorded for the week ending 29 Sep (exception: log review).",
            "The last restore test was on 11 Apr; none in Q3 although policy requires one each quarter (exception: recoverability).",
            "HR trail: EMP-DEMO-12 raised their own allowance at 21:40 and approved it; leaver EMP-DEMO-20 had payment details changed by direct SQL on a Saturday; event 1007 is missing and the EMP-DEMO-15 salary starts from an unlogged value (exceptions).",
            "Sales trail: INV-DEMO-101 was reduced by MYR 500 after posting, INV-DEMO-104 was deleted by direct SQL and INV-DEMO-103 is missing (exceptions).",
            "Purchasing trail: two laptop orders one day apart total MYR 6,300, above the MYR 5,000 limit; the valuation specialist is also an audit client, was invoiced above the order with no acceptance; a supplier was paid 1 day after a self-approved payment-detail change (exceptions).",
            "Stock trail: ITEM-DEMO-2 went negative, ITEM-DEMO-1 was written down 30 percent on a Saturday with no count sheet, and the ITEM-DEMO-3 receipt of 20 raised stock by 30 (exceptions).",
        ),
    ),
    "sdlc": AuditProgram(
        focus="sdlc",
        department="IT - Software development life cycle (SDLC)",
        objective="Confirm that each release traces from an approved requirement through independent code "
                  "review, recorded testing and user acceptance to an approved deployment with a rollback plan.",
        roles_audited=(
            AuditedRole("Business owner", "Approves requirements and signs user acceptance."),
            AuditedRole("Developer", "Builds the change; cannot approve own code review or deploy to production."),
            AuditedRole("Code reviewer", "Independently reviews and approves the code change."),
            AuditedRole("Tester / QA", "Records test results linked to acceptance criteria."),
            AuditedRole("Release manager", "Approves deployment after UAT and confirms the rollback plan."),
        ),
        assertions=(
            "Each change traces to an approved requirement (authorization).",
            "Code is independently reviewed before merge (segregation of duties).",
            "Testing and user acceptance are recorded before release (quality).",
            "Deployment is approved and separated from development (change control).",
            "A rollback plan exists and is rehearsed where policy requires (continuity).",
        ),
        core_evidence=(
            EvidenceItem("change_ticket", "Approved change ticket and requirement", "Shows the change was authorized."),
            EvidenceItem("code_review", "Code review record with reviewer and preparer",
                         "Shows independent review."),
            EvidenceItem("test_uat", "Test results and signed user acceptance", "Shows the change was verified."),
            EvidenceItem("deployment_record", "Deployment approval and production deployment log",
                         "Shows approval came before deployment and which build was released."),
        ),
        supplementary_evidence=(
            EvidenceItem("traceability_matrix", "Requirements traceability matrix",
                         "Links each requirement to a test."),
            EvidenceItem("rollback_plan", "Rollback plan and rehearsal record", "Shows the release can be reversed."),
            EvidenceItem("sdlc_policy", "SDLC and release policy", "Provides the criteria."),
        ),
        accepted_criteria=(
            "Entity policy or procedure", "ISO/IEC 27001:2022", "NIST SP 800-53 Rev. 5", "COBIT 2019",
            "ISACA ITAF 5th Edition", "Other approved engagement criteria",
        ),
        standard_references=(
            "ISO/IEC 27001:2022 Annex A 8.25 Secure development life cycle, 8.29 Security testing in development and acceptance, "
            "8.31 Separation of development, test and production environments, 8.32 Change management.",
            "NIST SP 800-53 Rev. 5 SA-3 System Development Life Cycle, SA-11 Developer Testing, CM-3 Configuration Change Control.",
            "COBIT 2019 BAI02 Requirements Definition, BAI03 Solutions Build, BAI06 IT Changes, BAI07 Change Acceptance.",
            "ISACA ITAF for IT audit planning, evidence and reporting.",
        ),
        segregation_conflicts=(
            "The developer approves their own code review.",
            "The developer deploys their own change to production.",
            "The tester also signs user acceptance on behalf of the business.",
        ),
        evidence_pack=(
            "demo_sdlc_audit.txt", "demo_sdlc_traceability_audit.txt", "sdlc_ev_change_tickets.csv",
            "sdlc_ev_code_reviews.csv", "sdlc_ev_test_uat.csv", "sdlc_ev_deployment_log.csv",
            "sdlc_ev_release_policy.txt",
        ),
        expected_findings=(
            "DEMO-R14 (CHG-DEMO-24) has a UAT summary but no business-owner sign-off and no rollback rehearsal (exception: acceptance).",
            "DEMO-R22 (CHG-DEMO-55) has no acceptance test identified for REQ-DEMO-18 (exception: traceability); review and approvals are otherwise in order.",
            "DEMO-R23 (CHG-DEMO-57) has no approved requirement, a self-approved code review, no tests, no release approval, and was deployed by its developer (multiple exceptions).",
        ),
    ),
}

# Department programmes shown first, then the IT general controls.
DEPARTMENT_FOCUSES = ("hr", "sales", "purchases")
IT_FOCUSES = ("dbms", "sdlc")
EVIDENCE_PACK_FILES = frozenset(name for program in PROGRAMS.values() for name in program.evidence_pack)


def evidence_rule_gaps(program: AuditProgram | None, *, prefix: str, criterion_source: str,
                       conclusion: str, evidence_obtained: list[str], document_count: int) -> list[str]:
    """Apply the department decision rules to one procedure. Empty means the rules are met."""
    if program is None:
        return []
    gaps = []
    if criterion_source and criterion_source not in program.accepted_criteria:
        gaps.append(f"{prefix}: {criterion_source} is not an accepted criterion source for a "
                    f"{program.department} audit.")
    unknown = set(evidence_obtained) - program.evidence_keys
    if unknown:
        gaps.append(f"{prefix}: remove evidence items that do not belong to the {program.department} programme.")
    obtained_core = [item for item in program.core_evidence if item.key in evidence_obtained]
    if conclusion == "no_exception":
        missing = [item.label for item in program.core_evidence if item.key not in evidence_obtained]
        if missing:
            gaps.append(f"{prefix}: a no-exception conclusion needs every core evidence item; missing "
                        + "; ".join(missing) + ".")
        if document_count < MIN_NO_EXCEPTION_DOCUMENTS:
            gaps.append(f"{prefix}: link at least {MIN_NO_EXCEPTION_DOCUMENTS} separate evidence documents "
                        "to corroborate a no-exception conclusion.")
    if conclusion == "exception" and not obtained_core:
        gaps.append(f"{prefix}: an exception must be supported by at least one core evidence item.")
    return gaps
