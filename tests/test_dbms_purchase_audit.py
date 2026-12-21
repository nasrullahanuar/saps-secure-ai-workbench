from datetime import date
import json
from pathlib import Path
import re
import secrets

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, inspect, select

from app.auth import hash_password
from app.database import _migrate_engagement_review_partner, initialize_database
from app.dbms_audit import parse_csv, run_purchase_caats
from app.main import create_app
from app.models import (AuditLog, Client, DbmsEvidence, Document, Draft, DraftCitation, Engagement,
                        Approval, PurchaseAuditException, PurchaseAuditFinding, PurchaseAuditPlan,
                        PurchaseAuditReport, PurchaseWorkingPaper, ReportReviewVersion, ReportVersion, User)


def csv(headers, *rows):
    return ",".join(headers) + "\n" + "\n".join(",".join(row) for row in rows) + "\n"


def rule_set(evidence):
    return {f.rule for f in run_purchase_caats(evidence)}


def test_purchase_duplicates_missing_support_mismatches_and_self_approval():
    evidence={
      "purchase_orders":csv(("po_id","supplier_id","quantity","amount","created_by","approved_by","approval_status"),
        ("PO-1","SUP-1","2","20","STAFF-1","STAFF-1","Approved")),
      "purchase_grns":csv(("grn_id","po_id","quantity"),("GRN-1","PO-1","1")),
      "purchase_invoices":csv(("invoice_id","po_id","grn_id","supplier_id","quantity","amount","created_by"),
        ("INV-1","PO-1","GRN-1","SUP-1","2","25","STAFF-2"),
        ("INV-1","PO-1","GRN-1","SUP-1","2","25","STAFF-2")),
      "purchase_payments":csv(("payment_id","invoice_id","po_id","grn_id","amount","created_by","approved_by","approval_status"),
        ("PAY-1","INV-1","PO-1","GRN-1","99","STAFF-3","STAFF-3","Approved"),
        ("PAY-2","INV-X","PO-X","GRN-X","4","STAFF-4","","Pending"),
        ("PAY-2","INV-X","PO-X","GRN-X","4","STAFF-4","","Pending")),
    }
    findings=run_purchase_caats(evidence)
    rules={f.rule for f in findings}
    assert {"duplicate_invoice","duplicate_payment","payment_missing_support","purchase_mismatch",
            "payment_amount_mismatch","same_person_approves"} <= rules
    assert sum(f.rule=="duplicate_invoice" for f in findings)==1
    assert sum(f.rule=="duplicate_payment" for f in findings)==1
    self_finding=next(f for f in findings if f.rule=="same_person_approves" and f.involved_person_id=="STAFF-1")
    assert self_finding.owner=="Unassigned"
    assert self_finding.owner=="Unassigned"


def test_supplier_bank_change_needs_approval_and_keeps_masked_synthetic_values():
    evidence={"purchase_change_log":csv(("change_id","changed_at","changed_by","record_type","record_id","field","old_value","new_value"),
      ("CHG-1","2026-12-01T10:00:00","STAFF-1","Supplier","SUP-1","bank_ref","MASKED-BANK-001","MASKED-BANK-002")),
      "purchase_approvals":csv(("transaction_id","approver_id","decision"),("OTHER","STAFF-2","Approved"))}
    finding=next(f for f in run_purchase_caats(evidence) if f.rule=="supplier_bank_change_unapproved")
    assert "MASKED-BANK-001" in finding.evidence and "MASKED-BANK-002" in finding.evidence
    assert finding.involved_person_id=="STAFF-1"


def test_former_staff_access_after_hours_duplicate_and_incomplete_records():
    evidence={
      "purchase_database_users":csv(("db_user_id","staff_id","status","staff_status"),
        ("DB-1","STAFF-1","Active","Resigned"),("DB-1","STAFF-1","Active","Resigned")),
      "purchase_change_log":csv(("change_id","changed_at","changed_by","record_type","record_id","field","old_value","new_value"),
        ("CHG-1","2026-12-01T20:00:00","STAFF-2","Supplier","SUP-1","status","old","new"),
        ("CHG-2","not-a-time","STAFF-2","Supplier","SUP-1","status","old","new")),
      "purchase_suppliers":csv(("supplier_id","status","bank_ref"),("","Active","MASKED-BANK-001")),
    }
    findings=run_purchase_caats(evidence)
    rules={f.rule for f in findings}
    assert {"resigned_active_access","out_of_hours_change","invalid_change_timestamp","duplicate_record","incomplete_record"} <= rules
    assert len([f for f in findings if f.rule=="duplicate_record"])==1
    assert len([f for f in findings if f.rule=="resigned_active_access"])==1


def test_purchase_samples_parse_cleanly_and_demonstrate_all_major_rules():
    folder=Path(__file__).resolve().parents[1]/"demo_uploads"/"dbms_purchase"
    names={"purchase_suppliers":"supplier_master.csv","purchase_orders":"purchase_orders.csv",
      "purchase_grns":"goods_received_notes.csv","purchase_invoices":"supplier_invoices.csv",
      "purchase_payments":"payments.csv","purchase_database_users":"purchase_database_users.csv",
      "purchase_change_log":"purchase_change_log.csv","purchase_approvals":"approval_list.csv"}
    evidence={key:(folder/name).read_text(encoding="utf-8-sig") for key,name in names.items()}
    assert all(not parse_csv(text,key)[1] for key,text in evidence.items())
    assert {"duplicate_invoice","duplicate_payment","payment_missing_support","purchase_mismatch",
      "payment_amount_mismatch","same_person_approves","supplier_bank_change_unapproved",
      "resigned_active_access","out_of_hours_change"} <= rule_set(evidence)


def setup(tmp_path, monkeypatch):
    for key,value in {"SAPS_DEMO_MODE":"true","MFA_REQUIRED":"false","SAPS_CLOUDFLARE_TUNNEL_HOST":"",
       "SAPS_CLOUDFLARE_TUNNEL_PASSPHRASE":"","SAPS_PUBLIC_HOST":""}.items(): monkeypatch.setenv(key,value)
    url=f"sqlite:///{(tmp_path/'dbms-purchase.db').as_posix()}"; factory=initialize_database(url)
    passwords={n:secrets.token_urlsafe(18) for n in ("auditor","unassigned","partner","unassigned_partner","other_partner","cosec")}
    with factory.begin() as session:
      client=Client(name="Synthetic Purchase Client",synthetic_code="SYN-PUR"); other=Client(name="Other Client",synthetic_code="SYN-OTHER")
      session.add_all((client,other)); session.flush(); ids={}; secrets_map={}
      for name,role in (("auditor","audit_staff"),("unassigned","audit_staff"),("partner","partner"),
                        ("unassigned_partner","partner"),("other_partner","partner"),("cosec","cosec_staff")):
        secrets_map[name]=pyotp.random_base32(); user=User(username=name,role=role,password_hash=hash_password(passwords[name]),totp_secret=secrets_map[name]); session.add(user);session.flush();ids[name]=user.id
      session.add_all((Engagement(user_id=ids["auditor"],client_id=client.id,service_line="audit"),
        Engagement(user_id=ids["partner"],client_id=client.id,service_line="audit"),
        Engagement(user_id=ids["other_partner"],client_id=client.id,service_line="audit")))
      auditor_engagement=session.scalar(select(Engagement).where(Engagement.user_id==ids["auditor"],
        Engagement.client_id==client.id,Engagement.service_line=="audit"))
      auditor_engagement.review_partner_id=ids["partner"]
      client_id,other_id=client.id,other.id
    class NeverOllama:
      def __getattr__(self,name): raise AssertionError(f"Rule-based Purchase checks must not call Ollama: {name}")
    app=create_app(url,data_dir=tmp_path/"store",ollama_client=NeverOllama())
    def sign_in(name):
      browser=TestClient(app,base_url="http://localhost",follow_redirects=False)
      response=browser.post("/login",data={"username":name,"password":passwords[name],"totp_code":pyotp.TOTP(secrets_map[name]).now()})
      assert response.status_code==303,response.text
      return browser
    return factory,sign_in,client_id,other_id


def test_engagement_partner_link_migration_preserves_rows_and_only_backfills_unambiguous_partner(tmp_path):
    engine=create_engine(f"sqlite:///{(tmp_path/'legacy-engagements.db').as_posix()}")
    with engine.begin() as connection:
      connection.exec_driver_sql("CREATE TABLE users (id INTEGER PRIMARY KEY, role VARCHAR(32) NOT NULL)")
      connection.exec_driver_sql("CREATE TABLE engagements (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, client_id INTEGER NOT NULL, service_line VARCHAR(40) NOT NULL, status VARCHAR(24) NOT NULL)")
      connection.exec_driver_sql("INSERT INTO users (id, role) VALUES (1, 'audit_staff'), (2, 'partner'), (3, 'audit_staff'), (4, 'partner'), (5, 'partner')")
      connection.exec_driver_sql("INSERT INTO engagements (id, user_id, client_id, service_line, status) VALUES (10, 1, 100, 'audit', 'active'), (20, 2, 100, 'audit', 'active'), (30, 3, 200, 'audit', 'active'), (40, 4, 200, 'audit', 'active'), (50, 5, 200, 'audit', 'active')")
    _migrate_engagement_review_partner(engine)
    inspector=inspect(engine)
    assert "review_partner_id" in {column["name"] for column in inspector.get_columns("engagements")}
    with engine.connect() as connection:
      linked=connection.exec_driver_sql("SELECT id, review_partner_id FROM engagements ORDER BY id").all()
    assert linked==[(10,2),(20,None),(30,None),(40,None),(50,None)]
    engine.dispose()


def test_partner_engagement_assignment_records_purchase_workpaper_reviewer(tmp_path,monkeypatch):
    factory,sign_in,client_id,_=setup(tmp_path,monkeypatch)
    partner=sign_in("partner")
    with factory.begin() as session:
      staff=User(username="new-purchase-auditor",role="audit_staff",password_hash=hash_password(secrets.token_urlsafe(18)),
        totp_secret=pyotp.random_base32())
      session.add(staff);session.flush();staff_id=staff.id
      partner_id=session.scalar(select(User.id).where(User.username=="partner"))
    response=partner.post("/admin/engagements/assign",data={
      "user_id":str(staff_id),"client_id":str(client_id),"service_line":"audit"})
    assert response.status_code==303
    with factory() as session:
      engagement=session.scalar(select(Engagement).where(Engagement.user_id==staff_id,
        Engagement.client_id==client_id,Engagement.service_line=="audit"))
      assert engagement and engagement.review_partner_id==partner_id


def test_purchase_assignment_role_upload_scanning_and_partner_approval(tmp_path,monkeypatch):
    factory,sign_in,client_id,other_id=setup(tmp_path,monkeypatch)
    auditor,partner=sign_in("auditor"),sign_in("partner")
    assert auditor.get(f"/dbms/purchase?client_id={client_id}").status_code==200
    assert auditor.get(f"/dbms/purchase?client_id={other_id}").status_code==403
    bad_upload=auditor.post("/dbms/purchase/evidence",data={"client_id":other_id,"category":"purchase_suppliers"},files={"file":("supplier_master.csv",b"supplier_id,status,bank_ref\nSUP-001,Active,MASKED-BANK-001\n","text/csv")})
    assert bad_upload.status_code==403
    assert auditor.post("/dbms/purchase/request",data={"client_id":other_id,"category":["purchase_suppliers"]}).status_code==403
    assert sign_in("cosec").get("/dbms/purchase").status_code==403
    folder=Path(__file__).resolve().parents[1]/"demo_uploads"/"dbms_purchase"
    samples={"purchase_suppliers":"supplier_master.csv","purchase_orders":"purchase_orders.csv","purchase_grns":"goods_received_notes.csv",
      "purchase_invoices":"supplier_invoices.csv","purchase_payments":"payments.csv","purchase_database_users":"purchase_database_users.csv",
      "purchase_change_log":"purchase_change_log.csv","purchase_approvals":"approval_list.csv"}
    for category,name in samples.items():
      res=auditor.post("/dbms/purchase/evidence",data={"client_id":client_id,"category":category},files={"file":(name,(folder/name).read_bytes(),"text/csv")})
      assert res.status_code==303,res.text
    with factory() as session:
      rows=list(session.scalars(select(DbmsEvidence)))
      assert len(rows)==8
      logs=list(session.scalars(select(AuditLog).where(AuditLog.event_type=="dbms_purchase_evidence_uploaded")))
      assert len(logs)==8
    run=auditor.post("/dbms/purchase/run",data={"client_id":client_id,"office_start":"09:00","office_end":"18:00","weekdays":["0","1","2","3","4"]})
    assert run.status_code==200
    assert "supplier bank detail change lacks approval" in run.text.lower()
    indexes=[int(x) for x in re.findall(r'name="owner_(\d+)"',run.text)]; assert indexes
    form={"client_id":str(client_id),"office_start":"09:00","office_end":"18:00","weekdays":[str(i) for i in range(5)]}
    for i in indexes: form[f"owner_{i}"]="Unassigned";form[f"due_date_{i}"]="2027-01-31"
    result=auditor.post("/dbms/purchase/report",data=form);assert result.status_code==303,result.text
    draft_id=int(re.search(r"draft-(\d+)",result.headers["location"])[1])
    with factory() as session:
      draft=session.get(Draft,draft_id);assert draft.draft_type=="dbms_purchase_caat_report" and "Owner: Unassigned" in draft.content
      assert len(list(session.scalars(select(DraftCitation).where(DraftCitation.draft_id==draft_id))))>=3
    assert auditor.post(f"/drafts/{draft_id}/submit").status_code==303
    assert partner.post(f"/drafts/{draft_id}/review",data={"version":"1"}).status_code==303
    assert partner.post(f"/drafts/{draft_id}/approve",data={"version":"1"}).status_code==303
    with factory() as session: assert session.get(Draft,draft_id).status=="approved"


def test_purchase_report_rejects_finding_owner_who_made_transaction(tmp_path,monkeypatch):
    _,sign_in,client_id,_=setup(tmp_path,monkeypatch); auditor=sign_in("auditor")
    root=Path(__file__).resolve().parents[1]/"demo_uploads"/"dbms_purchase"
    # Small two-file population creates a finding with STAFF-003 as involved maker.
    for category,name in (("purchase_orders","purchase_orders.csv"),("purchase_approvals","approval_list.csv")):
      auditor.post("/dbms/purchase/evidence",data={"client_id":client_id,"category":category},files={"file":(name,(root/name).read_bytes(),"text/csv")})
    run=auditor.post("/dbms/purchase/run",data={"client_id":client_id})
    ids=[int(x) for x in re.findall(r'name="owner_(\d+)"',run.text)]
    form={"client_id":str(client_id)}
    for i in ids: form[f"owner_{i}"]="Unassigned";form[f"due_date_{i}"]="2027-01-31"
    # Stable finding ordering has same-person approval first for these order rows.
    form["owner_0"]="STAFF-003"
    response=auditor.post("/dbms/purchase/report",data=form)
    assert response.status_code==422


def test_purchase_plan_create_update_is_persisted_once_per_engagement(tmp_path,monkeypatch):
    factory,sign_in,client_id,_=setup(tmp_path,monkeypatch); auditor=sign_in("auditor")
    payload={"client_id":client_id,"period_start":"2026-01-01","period_end":"2026-12-31",
      "objectives":"Assess approval, receipt, invoice and payment controls.",
      "scope":"Supplier setup, requisitions, orders, receipts, invoices, payments, access and changes.",
      "criteria":"Approved procurement policy and delegated authority matrix.",
      "risks":"Unauthorised supplier changes | Medium | High | Independently verify and approve supplier master changes\nDuplicate payments | High | High | Match payment records and reject duplicate identifiers",
      "audit_programme":"Trace supplier changes to independent approvals.\nMatch payments to invoices and receiving evidence.",
      "evidence_requirements":"Supplier master and supplier change approvals.\nPurchase orders, receiving notes, invoices and payment approvals."}
    created=auditor.post("/dbms/purchase/plan",data=payload)
    assert created.status_code==303 and "notice=plan_saved" in created.headers["location"]
    page=auditor.get(f"/dbms/purchase?client_id={client_id}")
    assert page.status_code==200 and "Purchase audit planning" in page.text
    assert "Duplicate payments" in page.text and "payment approvals" in page.text
    with factory() as session:
      plans=list(session.scalars(select(PurchaseAuditPlan)))
      assert len(plans)==1
      plan_id,engagement_id=plans[0].id,plans[0].engagement_id
      assert plans[0].client_id==client_id and plans[0].audit_period_end.isoformat()=="2026-12-31"
      assert len(json.loads(plans[0].risks_json))==2
      assert len(json.loads(plans[0].audit_programme_json))==2
      assert len(json.loads(plans[0].evidence_requirements_json))==2
      create_event=session.scalar(select(AuditLog).where(AuditLog.event_type=="dbms_purchase_plan_created"))
      assert create_event and str(engagement_id) in create_event.metadata_json
    payload["period_end"]="2027-03-31"
    payload["objectives"]="Updated: assess payment authorisation and supplier maintenance controls."
    updated=auditor.post("/dbms/purchase/plan",data=payload)
    assert updated.status_code==303
    with factory() as session:
      plans=list(session.scalars(select(PurchaseAuditPlan)))
      assert len(plans)==1 and plans[0].id==plan_id
      assert plans[0].objectives==payload["objectives"]
      assert plans[0].audit_period_end.isoformat()=="2027-03-31"
      assert session.scalar(select(func.count()).select_from(AuditLog).where(
        AuditLog.event_type=="dbms_purchase_plan_updated"))==1


def test_purchase_plan_rejects_missing_fields_and_invalid_period(tmp_path,monkeypatch):
    _,sign_in,client_id,_=setup(tmp_path,monkeypatch); auditor=sign_in("auditor")
    payload={"client_id":client_id,"period_start":"2026-01-01","period_end":"2026-12-31",
      "objectives":"Test purchasing controls.","scope":"Suppliers, orders and payments.",
      "criteria":"Approved purchasing policy.","risks":"Supplier change | Medium | High | Independent approval",
      "audit_programme":"Inspect supplier changes.","evidence_requirements":"Supplier master and change approvals."}
    missing=dict(payload);missing.pop("evidence_requirements")
    assert auditor.post("/dbms/purchase/plan",data=missing).status_code==422
    invalid=dict(payload);invalid["period_start"]="2026-12-31";invalid["period_end"]="2026-01-01"
    assert auditor.post("/dbms/purchase/plan",data=invalid).status_code==422
    invalid_risk=dict(payload);invalid_risk["risks"]="Supplier change | Urgent | High | Independent approval"
    assert auditor.post("/dbms/purchase/plan",data=invalid_risk).status_code==422


def test_purchase_plan_rejects_unassigned_and_cross_engagement_users(tmp_path,monkeypatch):
    _,sign_in,client_id,other_id=setup(tmp_path,monkeypatch)
    auditor=sign_in("auditor"); unassigned=sign_in("unassigned")
    payload={"client_id":client_id,"period_start":"2026-01-01","period_end":"2026-12-31",
      "objectives":"Test purchasing controls.","scope":"Suppliers and payments.","criteria":"Approved policy.",
      "risks":"Duplicate payment | High | High | Independently approve payments",
      "audit_programme":"Trace payment to invoice and approval.","evidence_requirements":"Invoices and payment approval records."}
    assert unassigned.post("/dbms/purchase/plan",data=payload).status_code==403
    cross_engagement=dict(payload);cross_engagement["client_id"]=other_id
    assert auditor.post("/dbms/purchase/plan",data=cross_engagement).status_code==403
    assert auditor.get(f"/dbms/purchase?client_id={other_id}").status_code==403


def test_purchase_exceptions_persist_stably_and_support_scoped_investigation(tmp_path,monkeypatch):
    factory,sign_in,client_id,other_id=setup(tmp_path,monkeypatch)
    auditor,unassigned=sign_in("auditor"),sign_in("unassigned")
    folder=Path(__file__).resolve().parents[1]/"demo_uploads"/"dbms_purchase"
    samples={"purchase_suppliers":"supplier_master.csv","purchase_orders":"purchase_orders.csv",
      "purchase_grns":"goods_received_notes.csv","purchase_invoices":"supplier_invoices.csv",
      "purchase_payments":"payments.csv","purchase_database_users":"purchase_database_users.csv",
      "purchase_change_log":"purchase_change_log.csv","purchase_approvals":"approval_list.csv"}
    for category,name in samples.items():
      response=auditor.post("/dbms/purchase/evidence",data={"client_id":client_id,"category":category},
        files={"file":(name,(folder/name).read_bytes(),"text/csv")})
      assert response.status_code==303
    run_data={"client_id":client_id,"office_start":"09:00","office_end":"18:00","weekdays":["0","1","2","3","4"]}
    assert auditor.post("/dbms/purchase/run",data=run_data).status_code==200
    with factory.begin() as session:
      records=list(session.scalars(select(PurchaseAuditException).where(PurchaseAuditException.client_id==client_id)))
      assert len(records)>=3
      ids=[record.exception_id for record in records]
      assert len(ids)==len(set(ids))
      assert all(record.engagement_id and record.source_document_id for record in records)
      assert all(record.evidence_category.startswith("purchase_") for record in records)
      exception_ids=[record.exception_id for record in records[:3]]
      supporting_document_id=records[1].source_document_id
      source_document_id=records[0].source_document_id
      engagement_id=records[0].engagement_id
      other_purchase=Document(client_id=other_id,service_line="audit",filename="other-purchase.csv",
        classification="internal",storage_path="documents/other-purchase.csv",content_hash="b"*64,
        ingestion_status="accepted")
      session.add(other_purchase);session.flush()
      session.add(DbmsEvidence(document_id=other_purchase.id,client_id=other_id,
        evidence_category="purchase_approvals",created_by=records[0].investigated_by or session.scalar(select(User.id).where(User.username=="auditor"))))
    workspace=auditor.get(f"/dbms/purchase?client_id={client_id}")
    assert 'id="purchase-exceptions"' in workspace.text and "potential exception" in workspace.text.lower()
    assert source_document_id and f"DOC-{source_document_id}" in workspace.text
    assert "CAAT rule:" in workspace.text and "Recommended audit procedure:" in workspace.text
    assert "PAX-" not in auditor.get(f"/dbms/hr?client_id={client_id}").text
    assert "PAX-" not in auditor.get(f"/dbms/sales?client_id={client_id}").text
    assert unassigned.post("/dbms/purchase/exception/investigate",data={"client_id":client_id,
      "exception_id":exception_ids[0],"classification":"cleared","investigation_notes":"No access."}).status_code==403
    assert auditor.post("/dbms/purchase/exception/investigate",data={"client_id":other_id,
      "exception_id":exception_ids[0],"classification":"cleared","investigation_notes":"Cross engagement attempt."}).status_code==403
    cleared=auditor.post("/dbms/purchase/exception/investigate",data={"client_id":client_id,
      "exception_id":exception_ids[0],"classification":"cleared","investigation_notes":"Compared source invoice to receiving record; the amount agrees.",
      "management_explanation":"Management confirmed this was a partial delivery.","corroborating_document_id":source_document_id})
    assert cleared.status_code==303
    confirmed=auditor.post("/dbms/purchase/exception/investigate",data={"client_id":client_id,
      "exception_id":exception_ids[1],"classification":"confirmed_control_deficiency","investigation_notes":"Matched payment to approval listing and confirmed the approval gap.",
      "management_explanation":"Management confirmed the payment bypassed the approval queue."})
    assert confirmed.status_code==303
    unresolved=auditor.post("/dbms/purchase/exception/investigate",data={"client_id":client_id,
      "exception_id":exception_ids[2],"classification":"unresolved_evidence_gap","investigation_notes":"The required supplier approval export was not provided."})
    assert unresolved.status_code==303
    blocked=auditor.post("/dbms/purchase/exception/investigate",data={"client_id":client_id,
      "exception_id":exception_ids[2],"classification":"confirmed_control_deficiency","investigation_notes":"Still waiting for corroboration."})
    assert blocked.status_code==422
    cross_evidence=auditor.post("/dbms/purchase/exception/investigate",data={"client_id":client_id,
      "exception_id":exception_ids[2],"classification":"confirmed_control_deficiency","investigation_notes":"Evidence belongs to another engagement.",
      "corroborating_document_id":other_purchase.id})
    assert cross_evidence.status_code==422
    resolved=auditor.post("/dbms/purchase/exception/investigate",data={"client_id":client_id,
      "exception_id":exception_ids[2],"classification":"confirmed_control_deficiency","investigation_notes":"The recovered approval export confirms the payment lacked authorisation.",
      "management_explanation":"Management agreed to correct the payment control.",
      "corroborating_document_id":supporting_document_id})
    assert resolved.status_code==303
    assert auditor.post("/dbms/purchase/exception/investigate",data={"client_id":client_id,
      "exception_id":exception_ids[0],"classification":"unknown","investigation_notes":"Invalid classification."}).status_code==422
    assert auditor.post("/dbms/purchase/exception/investigate",data={"client_id":client_id,
      "exception_id":exception_ids[0],"classification":"cleared","investigation_notes":" "}).status_code==422
    assert auditor.post("/dbms/purchase/run",data=run_data).status_code==200
    with factory() as session:
      records=list(session.scalars(select(PurchaseAuditException).where(PurchaseAuditException.engagement_id==engagement_id)))
      assert len(records)==len(ids) and {record.exception_id for record in records}==set(ids)
      latest={record.exception_id:record for record in records}
      assert latest[exception_ids[0]].classification=="cleared"
      assert latest[exception_ids[0]].investigation_notes.startswith("Compared source invoice")
      assert latest[exception_ids[0]].management_explanation.startswith("Management confirmed")
      assert latest[exception_ids[0]].corroborating_document_id==source_document_id
      assert latest[exception_ids[1]].classification=="confirmed_control_deficiency"
      assert latest[exception_ids[2]].classification=="confirmed_control_deficiency"
      assert latest[exception_ids[2]].corroborating_document_id==supporting_document_id
      logs=list(session.scalars(select(AuditLog).where(AuditLog.event_type=="dbms_purchase_exception_investigated")))
      assert len(logs)==4 and all(log.actor_user_id for log in logs)
      assert any(str(engagement_id) in log.metadata_json and "unresolved_evidence_gap" in log.metadata_json for log in logs)
    refreshed=auditor.get(f"/dbms/purchase?client_id={client_id}")
    assert "Investigation history (2 updates)" in refreshed.text
    assert "recovered approval export" in refreshed.text.lower()


def test_purchase_working_paper_conclusion_validation_review_and_resubmission(tmp_path,monkeypatch):
    factory,sign_in,client_id,other_id=setup(tmp_path,monkeypatch)
    auditor,partner=sign_in("auditor"),sign_in("partner")
    plan={"client_id":client_id,"period_start":"2026-01-01","period_end":"2026-12-31",
      "objectives":"Assess purchasing authorisation and payment accuracy.","scope":"Supplier, order, receipt, invoice and payment records.",
      "criteria":"Approved procurement and delegated authority policies.",
      "risks":"Unsupported payments | High | High | Match payments to approved orders and receipts",
      "audit_programme":"Trace payments to orders, receipts and approvals.",
      "evidence_requirements":"Supplier invoices, receiving notes and payment approvals."}
    assert auditor.post("/dbms/purchase/plan",data=plan).status_code==303
    folder=Path(__file__).resolve().parents[1]/"demo_uploads"/"dbms_purchase"
    samples={"purchase_suppliers":"supplier_master.csv","purchase_orders":"purchase_orders.csv",
      "purchase_grns":"goods_received_notes.csv","purchase_invoices":"supplier_invoices.csv",
      "purchase_payments":"payments.csv","purchase_database_users":"purchase_database_users.csv",
      "purchase_change_log":"purchase_change_log.csv","purchase_approvals":"approval_list.csv"}
    for category,name in samples.items():
      assert auditor.post("/dbms/purchase/evidence",data={"client_id":client_id,"category":category},
        files={"file":(name,(folder/name).read_bytes(),"text/csv")}).status_code==303
    assert auditor.post("/dbms/purchase/run",data={"client_id":client_id}).status_code==200
    with factory.begin() as session:
      exceptions=list(session.scalars(select(PurchaseAuditException).where(
        PurchaseAuditException.client_id==client_id).order_by(PurchaseAuditException.id)))
      assert len(exceptions)>=5
      engagement_id=exceptions[0].engagement_id
      plan_id=session.scalar(select(PurchaseAuditPlan.id).where(PurchaseAuditPlan.engagement_id==engagement_id))
      choices=[(exceptions[0],"cleared","no_control_deficiency",["control_deficiency"]),
        (exceptions[1],"cleared","unresolved_evidence_gap",["control_deficiency"]),
        (exceptions[2],"confirmed_control_deficiency","control_deficiency",["no_control_deficiency"]),
        (exceptions[3],"confirmed_control_deficiency","unresolved_evidence_gap",["no_control_deficiency"]),
        (exceptions[4],"unresolved_evidence_gap","unresolved_evidence_gap",["no_control_deficiency","control_deficiency"])]
      source_ids=[item.source_document_id for item,_,_,_ in choices]
      other_document=Document(client_id=other_id,service_line="audit",filename="foreign-purchase.csv",
        classification="internal",storage_path="documents/foreign-purchase.csv",content_hash="c"*64,
        ingestion_status="accepted")
      session.add(other_document);session.flush();other_document_id=other_document.id
      session.add(DbmsEvidence(document_id=other_document.id,client_id=other_id,
        evidence_category="purchase_approvals",created_by=session.scalar(select(User.id).where(User.username=="auditor"))))
      foreign_user=User(username="other-engagement-auditor",role="audit_staff",
        password_hash=hash_password(secrets.token_urlsafe(18)),totp_secret=pyotp.random_base32())
      session.add(foreign_user);session.flush()
      same_client_foreign_document=Document(client_id=client_id,service_line="audit",filename="other-engagement-purchase.csv",
        classification="internal",storage_path="documents/other-engagement-purchase.csv",content_hash="d"*64,
        ingestion_status="accepted",created_by=foreign_user.id)
      session.add(same_client_foreign_document);session.flush();same_client_foreign_document_id=same_client_foreign_document.id
      session.add(DbmsEvidence(document_id=same_client_foreign_document.id,client_id=client_id,
        evidence_category="purchase_approvals",created_by=foreign_user.id))
      foreign_engagement=Engagement(user_id=foreign_user.id,client_id=client_id,service_line="audit")
      session.add(foreign_engagement);session.flush()
      foreign_plan=PurchaseAuditPlan(engagement_id=foreign_engagement.id,client_id=client_id,
        audit_period_start=date(2026,1,1),audit_period_end=date(2026,12,31),objectives="Other engagement objectives",
        scope="Other engagement scope",criteria="Other engagement criteria",risks_json="[]",
        audit_programme_json="[]",evidence_requirements_json="[]",prepared_by=foreign_user.id)
      session.add(foreign_plan);session.flush()
      foreign_exception=PurchaseAuditException(exception_id=f"PAX-{foreign_engagement.id}-FOREIGN",
        engagement_id=foreign_engagement.id,client_id=client_id,rule="duplicate_invoice",title="Foreign exception",
        risk_level="High",description="Foreign engagement test exception",recommendation="Inspect invoice",
        evidence_category="purchase_invoices",source_document_id=source_ids[0],classification="cleared")
      session.add(foreign_exception);session.flush()
      foreign_paper=PurchaseWorkingPaper(working_paper_id=f"PWP-{foreign_engagement.id}-FOREIGN",
        engagement_id=foreign_engagement.id,client_id=client_id,plan_id=foreign_plan.id,
        exception_record_id=foreign_exception.id,exception_id=foreign_exception.exception_id,
        title="Foreign engagement paper",audit_objective="Other objective",identified_risk="Other risk",
        procedure_performed="Other procedure",source_document_id=source_ids[0],corroborating_document_id=None,
        evidence_references_json=json.dumps([{"document_id":source_ids[0],"reference":f"DOC-{source_ids[0]}"}]),
        test_results="Other result",auditor_observations="Other observation",conclusion="Other conclusion",
        conclusion_type="no_control_deficiency",prepared_by=foreign_user.id)
      session.add(foreign_paper);session.flush();foreign_paper_id=foreign_paper.id
    for exception,classification,valid_conclusion,_ in choices:
      response=auditor.post("/dbms/purchase/exception/investigate",data={"client_id":client_id,
        "exception_id":exception.exception_id,"classification":classification,
        "investigation_notes":"Compared exception to its original Purchase source record.",
        "corroborating_document_id":str(exception.source_document_id) if classification=="cleared" else ""})
      assert response.status_code==303
    unauthorized_payload={"client_id":client_id,"exception_id":choices[0][0].exception_id,
      "title":"Test paper","audit_objective":"Trace purchase","identified_risk":"Unsupported payment",
      "procedure_performed":"Matched to the order","test_results":"Matched","auditor_observations":"No difference.",
      "conclusion":"No deficiency was identified.","conclusion_type":"no_control_deficiency","submit_for_review":"true"}
    unassigned_auditor=sign_in("unassigned")
    assert unassigned_auditor.post("/dbms/purchase/working-papers/save",data=unauthorized_payload).status_code==403
    assert auditor.post("/dbms/purchase/working-papers/save",data={**unauthorized_payload,"client_id":other_id}).status_code==403
    assert sign_in("cosec").post("/dbms/purchase/working-papers/save",data=unauthorized_payload).status_code==403
    assert partner.post("/dbms/purchase/working-papers/save",data=unauthorized_payload).status_code==403
    cross_paper=auditor.post("/dbms/purchase/working-papers/save",data={**unauthorized_payload,
      "paper_id":str(foreign_paper_id)})
    assert cross_paper.status_code==404
    invalid_evidence={**unauthorized_payload,"additional_evidence_ids":[str(other_document_id)]}
    assert auditor.post("/dbms/purchase/working-papers/save",data=invalid_evidence).status_code==422
    foreign_engagement_evidence={**unauthorized_payload,"additional_evidence_ids":[str(same_client_foreign_document_id)]}
    assert auditor.post("/dbms/purchase/working-papers/save",data=foreign_engagement_evidence).status_code==422
    missing={**unauthorized_payload,"test_results":""}
    assert auditor.post("/dbms/purchase/working-papers/save",data=missing).status_code==422
    paper_ids=[]
    for index,(exception,classification,valid_conclusion,invalid_conclusions) in enumerate(choices):
      common={"client_id":client_id,"exception_id":exception.exception_id,"title":f"Purchase test {index+1}",
        "audit_objective":"Assess authorisation and matching for the selected purchase transaction.",
        "identified_risk":"An unsupported or inaccurate purchase may be paid.",
        "procedure_performed":"Compared the source transaction with its supporting order, receipt and approval.",
        "population_details":"Synthetic Purchase population for the audit period.","sample_details":f"Selected exception {exception.exception_id}.",
        "test_results":"Source records were traced and compared.","auditor_observations":"Evidence and exception details documented.",
        "conclusion":"Documented auditor conclusion based on the referenced evidence.","additional_evidence_ids":[str(source_ids[index])]}
      for invalid_conclusion in invalid_conclusions:
        invalid=auditor.post("/dbms/purchase/working-papers/save",data={**common,
          "conclusion_type":invalid_conclusion,"submit_for_review":"true"})
        assert invalid.status_code==422,(classification,invalid_conclusion,invalid.text)
      valid={**common,"conclusion_type":valid_conclusion}
      if index==0:
        saved=auditor.post("/dbms/purchase/working-papers/save",data=valid)
        assert saved.status_code==303
        with factory() as session:
          paper=session.scalar(select(PurchaseWorkingPaper).where(PurchaseWorkingPaper.exception_record_id==exception.id))
          assert paper and paper.review_status=="draft" and paper.conclusion_type==valid_conclusion and paper.plan_id==plan_id
          assert paper.engagement_id==engagement_id and paper.source_document_id==source_ids[index]
          assert paper.corroborating_document_id==source_ids[index]
          assert len(json.loads(paper.evidence_references_json))==1
          paper_id=paper.id
        submitted=auditor.post("/dbms/purchase/working-papers/save",data={**valid,"paper_id":str(paper_id),
          "submit_for_review":"true","test_results":"Updated after completing the sample test."})
      else:
        submitted=auditor.post("/dbms/purchase/working-papers/save",data={**valid,"submit_for_review":"true"})
      assert submitted.status_code==303,submitted.text
      with factory() as session:
        paper=session.scalar(select(PurchaseWorkingPaper).where(PurchaseWorkingPaper.exception_record_id==exception.id))
        assert paper and paper.review_status=="submitted" and paper.conclusion_type==valid_conclusion
        paper_ids.append(paper.id)
    first_paper_id=paper_ids[0]
    locked=auditor.post("/dbms/purchase/working-papers/save",data={**unauthorized_payload,
      "exception_id":choices[0][0].exception_id,"paper_id":str(first_paper_id),"submit_for_review":"false"})
    assert locked.status_code==409
    queue=partner.get("/approvals")
    assert queue.status_code==200 and 'id="purchase-working-papers"' in queue.text
    assert "Pending partner review (5)" in queue.text and "Purchase test 1" in queue.text
    assert "No Control Deficiency" in queue.text and "Submission date:" in queue.text and "Preparer:" in queue.text
    assert all(f"PWP-{engagement_id}-" in queue.text for _ in (0,))
    unassigned_partner=sign_in("unassigned_partner")
    assert "Purchase test 1" not in unassigned_partner.get("/approvals").text
    assert unassigned_partner.post(f"/dbms/purchase/working-papers/{first_paper_id}/review",
      data={"decision":"approved"}).status_code==403
    foreign_partner_client=sign_in("other_partner")
    assert foreign_partner_client.post(f"/dbms/purchase/working-papers/{first_paper_id}/review",
      data={"decision":"approved"}).status_code==403
    assert auditor.post(f"/dbms/purchase/working-papers/{first_paper_id}/review",
      data={"decision":"approved"}).status_code==403
    assert partner.post(f"/dbms/purchase/working-papers/{first_paper_id}/review",
      data={"decision":"returned"}).status_code==422
    with factory.begin() as session:
      paper=session.get(PurchaseWorkingPaper,first_paper_id)
      preparer_id=paper.prepared_by
      paper.prepared_by=session.scalar(select(User.id).where(User.username=="partner"))
    assert partner.post(f"/dbms/purchase/working-papers/{first_paper_id}/review",
      data={"decision":"approved"}).status_code==403
    with factory.begin() as session:
      session.get(PurchaseWorkingPaper,first_paper_id).prepared_by=preparer_id
    returned=partner.post(f"/dbms/purchase/working-papers/{first_paper_id}/review",
      data={"decision":"returned","comments":"Please clarify the sample selection and matching result."})
    assert returned.status_code==303
    returned_queue=partner.get("/approvals")
    assert "Returned for auditor revision (1)" in returned_queue.text
    revised=auditor.post("/dbms/purchase/working-papers/save",data={**unauthorized_payload,
      "exception_id":choices[0][0].exception_id,"paper_id":str(first_paper_id),
      "conclusion_type":"no_control_deficiency","population_details":"Full Purchase population reviewed.",
      "sample_details":"Revised sample details after partner comment.","submit_for_review":"true"})
    assert revised.status_code==303
    with factory.begin() as session:
      paper=session.get(PurchaseWorkingPaper,paper_ids[1])
      saved_refs=paper.evidence_references_json
      paper.evidence_references_json=json.dumps([{"document_id":same_client_foreign_document_id,
        "reference":f"DOC-{same_client_foreign_document_id}"}])
    invalid_scope=partner.post(f"/dbms/purchase/working-papers/{paper_ids[1]}/review",
      data={"decision":"approved","comments":"Checking evidence scope."})
    assert invalid_scope.status_code==409
    with factory.begin() as session:
      session.get(PurchaseWorkingPaper,paper_ids[1]).evidence_references_json=saved_refs
    with factory.begin() as session:
      exception=session.get(PurchaseAuditException,choices[0][0].id)
      previous_classification=exception.classification
      exception.classification="confirmed_control_deficiency"
    inconsistent=partner.post(f"/dbms/purchase/working-papers/{first_paper_id}/review",
      data={"decision":"approved","comments":"Checking conclusion validation."})
    assert inconsistent.status_code==409
    with factory.begin() as session:
      session.get(PurchaseAuditException,choices[0][0].id).classification=previous_classification
    assert partner.post(f"/dbms/purchase/working-papers/{first_paper_id}/review",
      data={"decision":"approved","comments":"Revised paper reviewed."}).status_code==303
    for paper_id in paper_ids[1:]:
      assert partner.post(f"/dbms/purchase/working-papers/{paper_id}/review",
        data={"decision":"approved","comments":"Reviewed."}).status_code==303
    with factory() as session:
      papers=list(session.scalars(select(PurchaseWorkingPaper).where(
        PurchaseWorkingPaper.engagement_id==engagement_id)))
      assert len(papers)==5 and all(paper.review_status=="approved" for paper in papers)
      assert all(paper.reviewer_id for paper in papers)
      logs=list(session.scalars(select(AuditLog).where(
        AuditLog.event_type.in_(("dbms_purchase_working_paper_saved","dbms_purchase_working_paper_submitted",
          "dbms_purchase_working_paper_reviewed")))))
      assert len(logs)>=12 and all(log.actor_user_id for log in logs)
      first_working_paper_id=session.get(PurchaseWorkingPaper,first_paper_id).working_paper_id
      submission_events=[json.loads(log.metadata_json) for log in logs
        if log.event_type=="dbms_purchase_working_paper_submitted" and
        json.loads(log.metadata_json).get("working_paper_id")==first_working_paper_id]
      assert [event["review_cycle"] for event in submission_events]==[1,2]
    assert partner.post(f"/dbms/purchase/working-papers/{first_paper_id}/review",
      data={"decision":"approved"}).status_code==404
    final_queue=partner.get("/approvals")
    assert "Approved working papers (5)" in final_queue.text
    assert "Resubmitted" in final_queue.text and "Please clarify the sample selection" in final_queue.text
    auditor_page=auditor.get(f"/dbms/purchase?client_id={client_id}")
    assert "Submitted and approved papers are locked" in auditor_page.text
    assert 'id="purchase-findings"' in auditor_page.text
    finding_payload={"client_id":client_id,"exception_id":choices[2][0].exception_id,
      "title":"Unapproved purchase payment","criteria":"Payments require documented approval before release.",
      "condition":"The tested payment had no matching approval record.","cause":"Auditor investigation did not establish a documented cause.",
      "effect":"An unsupported payment may result in financial loss.","risk_rating":"High",
      "recommendation":"Require a recorded independent approval before payment release.",
      "management_response":"Management response recorded for the synthetic test.",
      "responsible_person":"ROLE-PURCHASE-01","target_completion_date":"2027-03-31"}
    assert partner.post("/dbms/purchase/findings/save",data=finding_payload).status_code==403
    assert unassigned_auditor.post("/dbms/purchase/findings/save",data=finding_payload).status_code==403
    assert auditor.post("/dbms/purchase/findings/save",data={**finding_payload,"cause":""}).status_code==422
    for ineligible in (choices[0],choices[4]):
      assert auditor.post("/dbms/purchase/findings/save",data={**finding_payload,
        "exception_id":ineligible[0].exception_id}).status_code==409
    assert auditor.post("/dbms/purchase/findings/save",data={**finding_payload,
      "exception_id":choices[3][0].exception_id}).status_code==409
    assert auditor.post("/dbms/purchase/findings/save",data={**finding_payload,
      "exception_id":"PAX-FOREIGN-ENGAGEMENT"}).status_code==409
    with factory.begin() as session:
      paper=session.get(PurchaseWorkingPaper,paper_ids[2])
      saved_refs=paper.evidence_references_json
      paper.evidence_references_json=json.dumps([{"document_id":same_client_foreign_document_id,
        "reference":f"DOC-{same_client_foreign_document_id}"}])
    assert auditor.post("/dbms/purchase/findings/save",data=finding_payload).status_code==409
    with factory.begin() as session:
      session.get(PurchaseWorkingPaper,paper_ids[2]).evidence_references_json=saved_refs
    assert auditor.post("/dbms/purchase/findings/save",data=finding_payload).status_code==303
    with factory() as session:
      finding=session.scalar(select(PurchaseAuditFinding).where(
        PurchaseAuditFinding.engagement_id==engagement_id,
        PurchaseAuditFinding.exception_record_id==choices[2][0].id))
      assert finding and finding.status=="draft" and finding.report_draft_id is None
      assert finding.plan_id==plan_id and finding.working_paper_id==paper_ids[2]
      assert finding.exception_id==choices[2][0].exception_id and finding.prepared_by
      finding_id=finding.id; stable_finding_code=finding.finding_id
      assert {item["document_id"] for item in json.loads(finding.supporting_evidence_json)}=={source_ids[2]}
    updated=auditor.post("/dbms/purchase/findings/save",data={**finding_payload,
      "cause":"Management had not configured the approval workflow for this synthetic purchase.",
      "risk_rating":"Medium"})
    assert updated.status_code==303
    with factory() as session:
      found=list(session.scalars(select(PurchaseAuditFinding).where(
        PurchaseAuditFinding.engagement_id==engagement_id,
        PurchaseAuditFinding.exception_record_id==choices[2][0].id)))
      assert len(found)==1 and found[0].id==finding_id and found[0].finding_id==stable_finding_code
      assert found[0].risk_rating=="Medium" and found[0].cause.startswith("Management had not configured")
      events=list(session.scalars(select(AuditLog).where(AuditLog.event_type.in_(
        ("dbms_purchase_finding_created","dbms_purchase_finding_updated")))))
      assert len(events)==2 and all(item.actor_user_id for item in events)
    assert stable_finding_code in auditor.get(f"/dbms/purchase?client_id={client_id}").text
    assert partner.post("/dbms/purchase/report/generate",data={"client_id":client_id,
      "finding_ids":[str(finding_id)],"overall_conclusion":"Partner cannot prepare this report."}).status_code==403
    assert auditor.post("/dbms/purchase/report/generate",data={"client_id":client_id,
      "finding_ids":[str(finding_id)],"overall_conclusion":"Based on the procedures performed, the confirmed approval deficiency requires corrective action."}).status_code==303
    with factory.begin() as session:
      report=session.scalar(select(PurchaseAuditReport).where(PurchaseAuditReport.engagement_id==engagement_id))
      assert report and report.prepared_by
      report_draft_id=report.draft_id
      report_draft=session.get(Draft,report_draft_id)
      expected_report_category=choices[2][0].evidence_category
      expected_report_filename=session.get(Document,source_ids[2]).filename
      assert report_draft and report_draft.status=="draft" and report_draft.draft_type=="dbms_purchase_caat_report"
      assert "Audit objectives:" in report_draft.content and "CAAT results and investigation summary" in report_draft.content
      assert stable_finding_code in report_draft.content and "Management response:" in report_draft.content
      assert f"DOC-{source_ids[2]}" in report_draft.content and expected_report_category in report_draft.content
      assert session.scalar(select(PurchaseAuditFinding).where(PurchaseAuditFinding.id==finding_id)).report_draft_id==report_draft_id
      original_report_content=report_draft.content
      dbms=session.scalar(select(DbmsEvidence).where(DbmsEvidence.document_id==source_ids[2]))
      original_uploader=dbms.created_by
      dbms.created_by=session.scalar(select(User.id).where(User.username=="other-engagement-auditor"))
    assert auditor.post(f"/drafts/{report_draft_id}/submit").status_code==409
    with factory.begin() as session:
      session.scalar(select(DbmsEvidence).where(DbmsEvidence.document_id==source_ids[2])).created_by=original_uploader
      exception=session.get(PurchaseAuditException,choices[2][0].id)
      prior_classification=exception.classification
      exception.classification="cleared"
    assert auditor.post(f"/drafts/{report_draft_id}/submit").status_code==409
    with factory.begin() as session:
      session.get(PurchaseAuditException,choices[2][0].id).classification=prior_classification
      paper=session.get(PurchaseWorkingPaper,paper_ids[2])
      prior_conclusion=paper.conclusion_type
      paper.conclusion_type="unresolved_evidence_gap"
    assert auditor.post(f"/drafts/{report_draft_id}/submit").status_code==409
    with factory.begin() as session:
      session.get(PurchaseWorkingPaper,paper_ids[2]).conclusion_type=prior_conclusion
    assert auditor.get(f"/drafts/{report_draft_id}/export").status_code==409
    with factory.begin() as session:
      auditor_engagement=session.get(Engagement,engagement_id)
      assigned_partner_id=auditor_engagement.review_partner_id
      auditor_engagement.review_partner_id=None
    assert auditor.post(f"/drafts/{report_draft_id}/submit").status_code==409
    with factory.begin() as session:
      session.get(Engagement,engagement_id).review_partner_id=assigned_partner_id
    report_submission=auditor.post(f"/drafts/{report_draft_id}/submit")
    assert report_submission.status_code==303,report_submission.text
    assert auditor.get(f"/drafts/{report_draft_id}/export").status_code==409
    queue_reports=partner.get("/approvals")
    assert 'id="purchase-findings-reports"' in queue_reports.text
    assert f"Purchase Audit Report #{report_draft_id}" in queue_reports.text
    assert f"D{source_ids[2]}:C0" in queue_reports.text and expected_report_category in queue_reports.text
    assert auditor.post(f"/dbms/purchase/reports/{report_draft_id}/save",data={
      "content":original_report_content.replace("Management response recorded for the synthetic test.",
        "Management response was recorded and reviewed during report preparation.")}).status_code==409
    assert partner.post(f"/drafts/{report_draft_id}/review",data={"version":"1"}).status_code==303
    assert partner.post(f"/drafts/{report_draft_id}/reject",data={"version":"1"}).status_code==422
    returned=partner.post(f"/drafts/{report_draft_id}/reject",data={"version":"1",
      "comments":"Clarify the management response and conclusion wording."})
    assert returned.status_code==303
    assert auditor.get(f"/drafts/{report_draft_id}/export").status_code==409
    revised_content=original_report_content.replace("Management response recorded for the synthetic test.",
      "Management response was recorded and reviewed during report preparation.")
    assert auditor.post(f"/dbms/purchase/reports/{report_draft_id}/save",data={"content":revised_content}).status_code==303
    with factory() as session:
      assert session.get(Draft,report_draft_id).status=="draft"
    assert auditor.post(f"/drafts/{report_draft_id}/submit").status_code==303
    with factory() as session:
      versions=list(session.scalars(select(ReportVersion).where(ReportVersion.draft_id==report_draft_id).order_by(ReportVersion.number)))
      assert [version.number for version in versions]==[1,2]
      assert versions[0].citations[0]["category"]==expected_report_category
      assert versions[0].citations[0]["filename"]==expected_report_filename
      assert versions[0].citations[0]["finding_ids"]==[stable_finding_code]
      report_snapshot=versions[0].citations[0]["source_excerpt"]
      assert report_snapshot and source_ids[2]==versions[0].citations[0]["document_id"]
    assert partner.post(f"/drafts/{report_draft_id}/review",data={"version":"2"}).status_code==303
    approved=partner.post(f"/drafts/{report_draft_id}/approve",data={"version":"2",
      "comments":"Reviewed Purchase findings and citations."})
    assert approved.status_code==303
    assert auditor.post(f"/dbms/purchase/reports/{report_draft_id}/save",data={"content":revised_content}).status_code==409
    exported=auditor.get(f"/drafts/{report_draft_id}/export")
    assert exported.status_code==200 and f"purchase-audit-report-{report_draft_id}-v2.html" in exported.headers["content-disposition"]
    assert "Approved version 2" in exported.text and stable_finding_code in exported.text
    assert expected_report_filename in exported.text and "Reviewed Purchase findings and citations." in exported.text
    with factory() as session:
      draft=session.get(Draft,report_draft_id)
      report_versions=list(session.scalars(select(ReportVersion).where(ReportVersion.draft_id==report_draft_id)))
      reviews=list(session.scalars(select(ReportReviewVersion).join(Approval,
        Approval.id==ReportReviewVersion.approval_id).where(Approval.draft_id==report_draft_id)))
      approvals=list(session.scalars(select(Approval).where(Approval.draft_id==report_draft_id)))
      assert draft.status=="approved" and len(report_versions)==2 and len(reviews)==4
      assert [approval.decision for approval in approvals]==["under_review","returned","under_review","approved"]
      report_events=list(session.scalars(select(AuditLog).where(AuditLog.event_type.in_(
        ("dbms_purchase_report_created","dbms_purchase_report_revised","draft_submitted",
         "draft_under_review","draft_returned","draft_approved","draft_exported")))))
      assert len(report_events)>=8


def test_receipt_quantity_is_compared_to_order_without_invoice():
    evidence={
      "purchase_orders":csv(("po_id","supplier_id","quantity","amount","created_by","approved_by","approval_status"),
        ("PO-1","SUP-1","10","100","STAFF-1","STAFF-2","Approved")),
      "purchase_grns":csv(("grn_id","po_id","quantity"),("GRN-1","PO-1","8")),
    }
    findings=[f for f in run_purchase_caats(evidence) if f.rule=="purchase_mismatch"]
    assert len(findings)==1 and "PO-1" in findings[0].evidence and "GRN-1" in findings[0].evidence
