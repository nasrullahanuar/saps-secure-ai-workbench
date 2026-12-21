# HR Audit Phase 7: end-to-end validation record

Date: 2026-12-19

Release: 0.6.22
Data: fictional synthetic identifiers and records only.

## Execution summary

The HR focused suites (`tests/test_dbms_audit.py` and `tests/test_dbms_hr_workbench.py`) passed **32 tests**. The complete repository suite passed **124 tests**, with **1 skipped**. The skipped test is `tests/test_system_audit.py` live audit coverage, which is explicitly conditional on `SAPS_TEST_LIVE_AUDIT` and a running local Ollama model. Python compilation and the release/documentation checker also passed.

During test development, the first expanded HR run reported four failures: three were caused by fixtures concatenating distinct evidence-category CSVs into one file, and one compared duplicate rendered form values with the count of unique persisted exception records. The fixtures now model categories separately and compare unique stable IDs. The corrected focused run passed all 32 tests; the final full suite also passed.

The suite must run as a local HTTP test. In PowerShell, use `$env:SAPS_CLOUDFLARE_TUNNEL_HOST=" "; $env:SAPS_PUBLIC_HOST=" ";` before pytest. The whitespace values prevent dotenv from restoring the configured hosts, then the app trims them to empty. The developer `.env` enables a tunnel host, which makes the application set Secure cookies; an HTTP test client then loses its session and produces unrelated login/workflow failures. A raw run with that local deployment setting visible produced 45 failures, 79 passes and 1 skip. After masking the two host variables for the test process (without editing `.env`), the clean run produced 124 passes and 1 skip. The first result was an environment/test-transport mismatch; the failures did not reproduce in the local test configuration.

## CAAT expected and actual results

Each row below is tested with a synthetic case expected to flag and a clean comparison case expected not to flag. Actual means the assertions were observed passing in `test_all_hr_caat_rules_have_positive_negative_and_row_retention_cases`.

| Rule | Positive synthetic case expected | Negative comparison expected | Actual |
| --- | --- | --- | --- |
| `incomplete_columns` | Staff export omits the required `end_date` header; flag export limitation | All required headers supplied; no such flag | Pass: flag and clean comparison |
| `incomplete_record` | Required staff status is blank; retain and flag row | Active staff row with populated status; no such flag | Pass: flag and clean comparison |
| `duplicate_record` | Two staff rows share the same key; retain both and flag repeated key | Two distinct staff IDs; no such flag | Pass: flag and clean comparison; parser returns both rows |
| `resigned_active_access` | Resigned employee joins to active database account | Same employee joins to disabled account | Pass: flag and clean comparison |
| `invalid_change_timestamp` | Change timestamp is not parseable | Valid in-window timestamp | Pass: flag and clean comparison |
| `out_of_hours_change` | Weekday change at 08:00 under 09:00-18:00 window | Weekday change at 10:00 | Pass: flag and clean comparison |
| `salary_no_approval` | Salary change has no approved row for its change ID | Matching approved row from an independent approver | Pass: flag and clean comparison |
| `salary_self_approved` | Maker ID equals approved approver ID | Matching approval from another ID | Pass: flag and clean comparison |
| `backup_failed` | Backup status is Failed | Backup status is Success | Pass: flag and clean comparison |
| `backup_not_restore_tested` | Restore test is No/blank | Restore test is Yes and restore status Passed | Pass: flag and clean comparison |

Other tests confirm malformed timestamps do not stop other checks, office weekdays can be configured, all five synthetic example CSVs parse with their expected headers, data-quality rows remain available, and the upload screen counts duplicates and incomplete records. The CAAT reports repeated-key screening exceptions; the upload status separately exposes the duplicate-row count. A flagged item is a stable exception record after a run, not a finding.

## Workflow and permission validation

The browser/database workflow tests observed:

1. **Planning:** save a plan with period, objectives, scope, criteria, two risk assessments and two programme steps; update the same plan; verify it stays on the assigned engagement. Reversed dates return 422. Unassigned-client and non-audit-role saves are denied.
2. **Evidence:** upload each of the five sample CSVs. Invalid extension and unreadable bytes are rejected; missing headers are rejected before persistence. Duplicate and incomplete records are retained and show counts/status. Requested missing categories are logged and shown on the HR workspace. A legacy SQLite schema upgrade preserves evidence, document and audit-log rows.
3. **CAAT and investigation:** run the checks; verify exception IDs remain stable on deterministic rerun, one record exists per stable ID, and each exception links to its evidence category's source document. Save investigation notes, management explanations and corroborating evidence. Save each of the three classifications; attempted formal finding saves for cleared, confirmed-but-unworked, and unresolved exceptions are rejected.
4. **Working papers:** create and persist the paper with plan/exception/evidence links. Unsupported conclusion/classification combinations are rejected. Submit-for-review validation requires performed procedure, results, observations, investigation and conclusion plus cited evidence. Submitted and approved papers reject edits. Partner return requires comments, permits auditor correction/resubmission, and a later partner approval is recorded. Audit events are asserted.
5. **Formal finding and report:** a finding requires explicit confirmed-deficiency classification and a submitted or approved working paper concluding deficiency. Incomplete report information is rejected. The report snapshot contains the auditor-entered finding fields and working-paper ID; citations link to the staff and user source documents. My Drafts version 1 is submitted and returned with comments; a revised version 2 is resubmitted and approved by the partner. Cleared and unresolved exceptions are excluded by the server-side gate.
6. **Authorization:** audit staff cannot plan/upload/investigate for another client; an unassigned staff member cannot open the evidence document; non-audit staff are denied the HR routes; the assigned partner can review and decide papers and reports; independent review is enforced. Important planning, upload, CAAT, investigation, working-paper, finding and report actions write audit events.
7. **Knowledge base:** the help route test finds all 14 requested section anchors and all 10 implemented rule IDs and verifies it is linked from HR workspace. Non-audit access is denied.

## Full lifecycle demonstration

`test_formal_hr_finding_requires_confirmed_exception_and_workpaper_and_versions_report` executes this synthetic scenario:

`Plan -> staff/user CSV upload -> CAAT -> confirmed exception investigation -> cited working paper -> partner paper approval -> formal finding -> cited report draft -> partner return -> revised version 2 -> final approval`.

The companion working-paper test exercises a separate unresolved-evidence-gap case through partner return, correction and approval. The investigation tests also save a cleared classification. Server-side guards prevent both cases from entering formal findings. A separate e2e check confirms that rule flags alone cannot create a report draft.

## Regression commands and outcomes

With the two host variables masked for the local test process:

- `python -m pytest tests/test_dbms_audit.py tests/test_dbms_hr_workbench.py -q`: **32 passed**.
- `python -m pytest -q`: **124 passed, 1 skipped**.
- `python -m compileall -q app tests`: passed.
- `python -m scripts.check_release --base HEAD`: passed for release 0.6.22.

The full suite includes HR, CAAT, Purchase, Sales, shared report-review, role/permission and egress-control tests. The optional live-Ollama test was not run; no claim is made about an external model or live service.

## Known limits

- The CAAT rules screen uploaded populations. Completeness against the real source population, policy applicability, identity mapping and evidence reliability still require auditor verification.
- Timestamp screening compares the ISO timestamp's wall-clock time with configured office hours; auditors must establish and normalize the client timezone before interpreting results.
- A duplicate-key result indicates repeated key values and does not decide whether records are invalid; reconcile the full rows to the authoritative system.
- The optional live Ollama audit integration was skipped. The deterministic HR CAAT and persisted audit workflow do not depend on Ollama.
- In this workspace, the user `.env` enables HTTPS tunnel cookie behavior. Full local HTTP tests need the process-level host overrides described above; production tunnel configuration must remain as deployed.
