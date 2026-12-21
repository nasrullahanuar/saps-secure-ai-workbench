from datetime import datetime, timezone

from app.dbms_audit import parse_csv, run_hr_caats
from app.main import format_malaysia_time
import pytest


def csv(headers, *rows):
    return ",".join(headers) + "\n" + "\n".join(",".join(row) for row in rows) + "\n"


def rules(evidence):
    return {finding.rule for finding in run_hr_caats(evidence)}


def test_dbms_review_datetime_display_uses_malaysia_time_for_aware_and_sqlite_values():
    utc_value = datetime(2026, 12, 20, 16, 30, tzinfo=timezone.utc)
    sqlite_value = datetime(2026, 12, 20, 16, 30)
    assert format_malaysia_time(utc_value) == "2026-12-21 00:30"
    assert format_malaysia_time(sqlite_value) == "2026-12-21 00:30"


def test_resigned_staff_with_active_database_user_is_flagged():
    evidence = {
        "staff": csv(("staff_id", "status", "end_date"), ("STAFF-002", "Resigned", "2026-11-10")),
        "database_users": csv(("db_user_id", "staff_id", "status"), ("DB-USER-002", "STAFF-002", "Active")),
    }
    finding, = [item for item in run_hr_caats(evidence) if item.rule == "resigned_active_access"]
    assert finding.risk_level == "High"
    assert "STAFF-002" in finding.evidence
    assert finding.recommendation


def test_changes_outside_weekday_nine_to_six_are_flagged_and_configurable():
    evidence = {"change_log": csv(
        ("change_id", "changed_at", "changed_by", "record_type", "record_id", "field", "old_value", "new_value"),
        ("CHG-001", "2026-12-01T08:59:00", "STAFF-001", "Access", "DB-001", "role", "Reader", "Editor"),
        ("CHG-002", "2026-12-01T18:00:00", "STAFF-001", "Access", "DB-001", "role", "Reader", "Editor"),
        ("CHG-003", "2026-12-05T10:00:00", "STAFF-001", "Access", "DB-001", "role", "Reader", "Editor"),
    )}
    flagged = [f.evidence for f in run_hr_caats(evidence) if f.rule == "out_of_hours_change"]
    assert len(flagged) == 2
    assert len(run_hr_caats(evidence, office_start="09:00", weekdays=(0, 1, 2, 3, 4, 5))) == 1


def test_salary_changes_without_approval_or_self_approved_are_flagged():
    evidence = {
        "change_log": csv(
            ("change_id", "changed_at", "changed_by", "record_type", "record_id", "field", "old_value", "new_value"),
            ("CHG-001", "2026-12-01T10:00:00", "STAFF-001", "Salary", "STAFF-001", "band", "B1", "B2"),
            ("CHG-002", "2026-12-01T10:00:00", "STAFF-002", "Salary", "STAFF-002", "band", "B1", "B2"),
        ),
        "salary_approvals": csv(
            ("change_id", "approver_id", "decision"),
            ("CHG-002", "STAFF-002", "Approved"),
        ),
    }
    assert {f.rule for f in run_hr_caats(evidence)} >= {"salary_no_approval", "salary_self_approved"}


def test_duplicate_and_incomplete_rows_are_flagged():
    evidence = {"database_users": csv(
        ("db_user_id", "staff_id", "status"),
        ("DB-001", "STAFF-001", "Active"),
        ("DB-001", "STAFF-001", "Active"),
        ("DB-002", "", ""),
    )}
    assert {f.rule for f in run_hr_caats(evidence)} >= {"duplicate_record", "incomplete_record"}
    incomplete = {"database_users": "db_user_id,staff_id\nDB-001,STAFF-001\n"}
    assert "incomplete_columns" in rules(incomplete)


def test_failed_backup_and_backup_without_successful_restore_are_flagged():
    evidence = {"backup_restore": csv(
        ("backup_id", "backup_at", "status", "restore_tested", "restore_status"),
        ("BACKUP-001", "2026-12-01T02:00:00", "Failed", "No", "Failed"),
        ("BACKUP-002", "2026-12-02T02:00:00", "Success", "No", ""),
    )}
    flagged = [f.rule for f in run_hr_caats(evidence)]
    assert flagged.count("backup_failed") == 1
    assert flagged.count("backup_not_restore_tested") == 2


def test_privacy_scanner_keeps_required_synthetic_hr_fields():
    staff_text = "staff_id,status,end_date\nSTAFF-002,Resigned,2026-11-10\n"
    users_text = "db_user_id,staff_id,status\nDB-USER-002,STAFF-002,Active\n"
    staff_rows, staff_missing = parse_csv(staff_text, "staff")
    user_rows, user_missing = parse_csv(users_text, "database_users")
    assert not staff_missing and not user_missing
    assert staff_rows == [{"staff_id": "STAFF-002", "status": "Resigned", "end_date": "2026-11-10"}]
    assert user_rows == [{"db_user_id": "DB-USER-002", "staff_id": "STAFF-002", "status": "Active"}]
    assert "STAFF-002" in staff_text



def test_active_staff_need_no_end_date_but_leavers_do():
    evidence = {"staff": csv(("staff_id", "status", "end_date"),
        ("STAFF-001", "Active", ""), ("STAFF-002", "Resigned", ""))}
    incomplete = [f for f in run_hr_caats(evidence) if f.rule == "incomplete_record"]
    assert len(incomplete) == 1
    assert "end_date" in incomplete[0].evidence

def test_malformed_timestamp_is_flagged_without_stopping_other_checks():
    evidence = {"change_log": csv(
        ("change_id", "changed_at", "changed_by", "record_type", "record_id", "field", "old_value", "new_value"),
        ("CHG-001", "not-a-time", "STAFF-001", "Access", "DB-001", "role", "Reader", "Editor"),
    )}
    assert "invalid_change_timestamp" in rules(evidence)



def test_synthetic_hr_exports_include_rule_hits_and_keep_required_fields():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1] / "demo_uploads" / "dbms_hr"
    categories = {
        "staff": "staff_list.csv", "database_users": "database_users.csv",
        "change_log": "change_log.csv", "salary_approvals": "salary_approvals.csv",
        "backup_restore": "backup_restore_log.csv",
    }
    evidence = {category: (root / filename).read_text(encoding="utf-8-sig")
                for category, filename in categories.items()}
    findings = run_hr_caats(evidence)
    assert {f.rule for f in findings} >= {
        "resigned_active_access", "out_of_hours_change", "salary_no_approval",
        "salary_self_approved", "duplicate_record", "incomplete_record",
        "backup_failed", "backup_not_restore_tested",
    }
    for category, text in evidence.items():
        _, missing = parse_csv(text, category)
        assert not missing


CHANGE_HEADERS = ("change_id", "changed_at", "changed_by", "record_type", "record_id", "field", "old_value", "new_value")


@pytest.mark.parametrize("positive,negative,rule_id,row_counts", [
    ({"staff": "staff_id,status\nSTAFF-101,Active\n"},
     {"staff": csv(("staff_id", "status", "end_date"), ("STAFF-101", "Active", ""))},
     "incomplete_columns", {"staff": 1}),
    ({"staff": csv(("staff_id", "status", "end_date"), ("STAFF-101", "", ""))},
     {"staff": csv(("staff_id", "status", "end_date"), ("STAFF-101", "Active", ""))},
     "incomplete_record", {"staff": 1}),
    ({"staff": csv(("staff_id", "status", "end_date"),
                   ("STAFF-101", "Active", ""), ("STAFF-101", "Active", ""))},
     {"staff": csv(("staff_id", "status", "end_date"), ("STAFF-101", "Active", ""),
                   ("STAFF-102", "Active", ""))}, "duplicate_record", {"staff": 2}),
    ({"staff": csv(("staff_id", "status", "end_date"), ("STAFF-101", "Resigned", "2026-10-01")),
      "database_users": "db_user_id,staff_id,status\nDB-101,STAFF-101,Active\n"},
     {"staff": csv(("staff_id", "status", "end_date"), ("STAFF-101", "Resigned", "2026-10-01")),
      "database_users": "db_user_id,staff_id,status\nDB-101,STAFF-101,Disabled\n"},
     "resigned_active_access", {"staff": 1, "database_users": 1}),
    ({"change_log": csv(CHANGE_HEADERS, ("CHG-101", "not-a-time", "STAFF-101", "Access", "DB-101", "role", "Reader", "Editor"))},
     {"change_log": csv(CHANGE_HEADERS, ("CHG-101", "2026-12-01T10:00:00", "STAFF-101", "Access", "DB-101", "role", "Reader", "Editor"))},
     "invalid_change_timestamp", {"change_log": 1}),
    ({"change_log": csv(CHANGE_HEADERS, ("CHG-101", "2026-12-01T08:00:00", "STAFF-101", "Access", "DB-101", "role", "Reader", "Editor"))},
     {"change_log": csv(CHANGE_HEADERS, ("CHG-101", "2026-12-01T10:00:00", "STAFF-101", "Access", "DB-101", "role", "Reader", "Editor"))},
     "out_of_hours_change", {"change_log": 1}),
    ({"change_log": csv(CHANGE_HEADERS, ("CHG-101", "2026-12-01T10:00:00", "STAFF-101", "Salary", "STAFF-101", "band", "B1", "B2"))},
     {"change_log": csv(CHANGE_HEADERS, ("CHG-101", "2026-12-01T10:00:00", "STAFF-101", "Salary", "STAFF-101", "band", "B1", "B2")),
      "salary_approvals": "change_id,approver_id,decision\nCHG-101,STAFF-102,Approved\n"},
     "salary_no_approval", {"change_log": 1}),
    ({"change_log": csv(CHANGE_HEADERS, ("CHG-101", "2026-12-01T10:00:00", "STAFF-101", "Salary", "STAFF-101", "band", "B1", "B2")),
      "salary_approvals": "change_id,approver_id,decision\nCHG-101,STAFF-101,Approved\n"},
     {"change_log": csv(CHANGE_HEADERS, ("CHG-101", "2026-12-01T10:00:00", "STAFF-101", "Salary", "STAFF-101", "band", "B1", "B2")),
      "salary_approvals": "change_id,approver_id,decision\nCHG-101,STAFF-102,Approved\n"},
     "salary_self_approved", {"change_log": 1, "salary_approvals": 1}),
    ({"backup_restore": csv(("backup_id", "backup_at", "status", "restore_tested", "restore_status"),
                             ("BKP-101", "2026-12-01T02:00:00", "Failed", "Yes", "Passed"))},
     {"backup_restore": csv(("backup_id", "backup_at", "status", "restore_tested", "restore_status"),
                             ("BKP-101", "2026-12-01T02:00:00", "Success", "Yes", "Passed"))},
     "backup_failed", {"backup_restore": 1}),
    ({"backup_restore": csv(("backup_id", "backup_at", "status", "restore_tested", "restore_status"),
                             ("BKP-101", "2026-12-01T02:00:00", "Success", "No", ""))},
     {"backup_restore": csv(("backup_id", "backup_at", "status", "restore_tested", "restore_status"),
                             ("BKP-101", "2026-12-01T02:00:00", "Success", "Yes", "Passed"))},
     "backup_not_restore_tested", {"backup_restore": 1}),
])
def test_all_hr_caat_rules_have_positive_negative_and_row_retention_cases(
        positive, negative, rule_id, row_counts):
    positive_results = run_hr_caats(positive)
    matches = [finding for finding in positive_results if finding.rule == rule_id]
    assert matches, f"{rule_id}: expected positive test flag missing"
    assert all(finding.evidence_category in positive and finding.evidence for finding in matches)
    for category, expected_count in row_counts.items():
        records, missing = parse_csv(positive[category], category)
        assert len(records) == expected_count  # incomplete and duplicate rows remain in the population
        assert bool(missing) is (rule_id == "incomplete_columns" and category == "staff")

    for category, text in negative.items():
        records, missing = parse_csv(text, category)
        assert records and not missing
    negative_results = run_hr_caats(negative)
    assert rule_id not in {finding.rule for finding in negative_results}, (
        f"{rule_id}: unexpected flag in negative control case"
    )
