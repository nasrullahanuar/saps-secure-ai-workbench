from pathlib import Path
import json
import re
import secrets

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.auth import hash_password
from app.database import initialize_database
from app.dbms_audit import parse_csv, run_sales_caats
from app.main import create_app
from app.models import (AuditLog, Client, DbmsEvidence, Draft, DraftCitation, Engagement, SalesAuditException,
                        SalesAuditFinding, SalesAuditPlan, SalesWorkingPaper, ReportVersion, Approval, User)


def csv(headers, *rows):
    return ",".join(headers) + "\n" + "\n".join(",".join(row) for row in rows) + "\n"


def rules(evidence):
    return {finding.rule for finding in run_sales_caats(evidence)}


def test_sales_invoice_numbers_and_order_delivery_support():
    evidence={
      "sales_invoices":csv(("invoice_number","order_id","delivery_id","customer_id","quantity","unit_price","amount","discount","created_by"),
        ("INV-1","SO-1","DN-1","C-1","2","10","20","0","STAFF-001"),
        ("INV-1","SO-1","DN-1","C-1","2","10","20","0","STAFF-001"),
        ("","SO-1","DN-1","C-1","2","10","20","0","STAFF-002"),
        ("INV-3","SO-X","DN-X","C-1","2","10","20","0","STAFF-003")),
    }
    found=run_sales_caats(evidence); got={f.rule for f in found}
    assert {"duplicate_invoice_number","missing_invoice_number","invoice_missing_order_delivery"} <= got
    assert sum(f.rule=="duplicate_invoice_number" for f in found)==1
    assert sum(f.rule=="missing_invoice_number" for f in found)==1


def test_sales_price_quantity_discount_and_amount_reconciliation():
    evidence={
      "sales_orders":csv(("order_id","customer_id","quantity","unit_price","amount","discount","created_by"),
        ("SO-1","C-1","10","10","100","0","STAFF-001")),
      "sales_deliveries":csv(("delivery_id","order_id","quantity"),("DN-1","SO-1","8")),
      "sales_invoices":csv(("invoice_number","order_id","delivery_id","customer_id","quantity","unit_price","amount","discount","created_by"),
        ("INV-1","SO-1","DN-1","C-1","10","12","120","0","STAFF-002")),
    }
    findings=[f for f in run_sales_caats(evidence) if f.rule=="sales_price_amount_mismatch"]
    assert len(findings)==1
    assert "unit_price" in findings[0].evidence and "amount" in findings[0].evidence and "delivered" in findings[0].evidence


def test_sales_discount_and_credit_limit_changes_require_approval():
    evidence={
      "sales_change_log":csv(("change_id","changed_at","changed_by","record_type","record_id","field","old_value","new_value"),
        ("CHG-1","2026-12-01T10:00:00","STAFF-001","Order","SO-1","discount","0","5"),
        ("CHG-2","2026-12-01T10:00:00","STAFF-002","Customer","C-1","credit_limit","100","500")),
      "sales_approvals":csv(("transaction_id","approver_id","decision"),("OTHER","STAFF-003","Approved")),
    }
    findings=[f for f in run_sales_caats(evidence) if f.rule=="sales_change_without_approval"]
    assert len(findings)==2
    assert {f.involved_person_id for f in findings}=={"STAFF-001","STAFF-002"}


def test_sales_receipts_former_access_and_after_hours_changes():
    evidence={
      "sales_invoices":csv(("invoice_number","order_id","delivery_id","customer_id","quantity","unit_price","amount","discount","created_by"),
        ("INV-1","SO-1","DN-1","C-1","1","10","10","0","STAFF-001")),
      "sales_receipts":csv(("receipt_id","invoice_number","amount","received_at","received_by"),
        ("REC-1","INV-1","8","2026-12-01T10:00:00","STAFF-002")),
      "sales_database_users":csv(("db_user_id","staff_id","status","staff_status"),
        ("DB-1","STAFF-003","Active","Former")),
      "sales_change_log":csv(("change_id","changed_at","changed_by","record_type","record_id","field","old_value","new_value"),
        ("CHG-1","2026-12-01T20:00:00","STAFF-004","Customer","C-1","status","A","B")),
    }
    assert {"receipt_invoice_mismatch","resigned_active_access","out_of_hours_change"} <= rules(evidence)


def test_sales_synthetic_exports_preserve_scanner_required_fields_and_hit_rules():
    root=Path(__file__).resolve().parents[1]/"demo_uploads"/"dbms_sales"
    samples={"sales_customers":"customer_master.csv","sales_orders":"sales_orders.csv",
      "sales_deliveries":"delivery_notes.csv","sales_invoices":"sales_invoices.csv","sales_receipts":"receipts.csv",
      "sales_database_users":"sales_database_users.csv","sales_change_log":"sales_change_log.csv","sales_approvals":"sales_approval_list.csv"}
    evidence={key:(root/name).read_text(encoding="utf-8-sig") for key,name in samples.items()}
    assert all(not parse_csv(text,key)[1] for key,text in evidence.items())
    assert {"duplicate_invoice_number","missing_invoice_number","invoice_missing_order_delivery",
      "sales_price_amount_mismatch","sales_change_without_approval","receipt_invoice_mismatch",
      "resigned_active_access","out_of_hours_change"} <= rules(evidence)


def setup(tmp_path, monkeypatch):
    for key,value in {"SAPS_DEMO_MODE":"true","MFA_REQUIRED":"false","SAPS_CLOUDFLARE_TUNNEL_HOST":"",
      "SAPS_CLOUDFLARE_TUNNEL_PASSPHRASE":"","SAPS_PUBLIC_HOST":""}.items(): monkeypatch.setenv(key,value)
    url=f"sqlite:///{(tmp_path/'dbms-sales.db').as_posix()}";factory=initialize_database(url)
    passwords={name:secrets.token_urlsafe(18) for name in ("auditor","partner","unassigned","unassigned_partner","cosec")}
    with factory.begin() as session:
      client=Client(name="Synthetic Sales Client",synthetic_code="SYN-SALES");other=Client(name="Other Client",synthetic_code="SYN-OTHER")
      session.add_all((client,other));session.flush();ids={};totp={}
      for name,role in (("auditor","audit_staff"),("partner","partner"),("unassigned","audit_staff"),
                        ("unassigned_partner","partner"),("cosec","cosec_staff")):
        totp[name]=pyotp.random_base32(); user=User(username=name,role=role,password_hash=hash_password(passwords[name]),totp_secret=totp[name]);session.add(user);session.flush();ids[name]=user.id
      session.add_all((Engagement(user_id=ids["auditor"],client_id=client.id,service_line="audit"),Engagement(user_id=ids["partner"],client_id=client.id,service_line="audit")))
      client_id,other_id=client.id,other.id
    class NeverOllama:
      def __getattr__(self,name): raise AssertionError(f"Sales CAATs must not call Ollama: {name}")
    app=create_app(url,data_dir=tmp_path/"store",ollama_client=NeverOllama())
    def sign_in(name):
      browser=TestClient(app,base_url="http://127.0.0.1",follow_redirects=False)
      response=browser.post("/login",data={"username":name,"password":passwords[name],"totp_code":pyotp.TOTP(totp[name]).now()})
      assert response.status_code==303
      return browser
    return factory,sign_in,client_id,other_id


def test_sales_assignment_scanning_report_and_partner_approval(tmp_path,monkeypatch):
    factory,sign_in,client_id,other_id=setup(tmp_path,monkeypatch);auditor,partner=sign_in("auditor"),sign_in("partner")
    page=auditor.get(f"/dbms/sales?client_id={client_id}")
    assert page.status_code==200 and "Sales DBMS audit" in page.text and "Customer master" in page.text
    assert auditor.get(f"/dbms/sales?client_id={other_id}").status_code==403
    sample=auditor.get("/profile/manual/audit/samples/customer_master.csv")
    assert sample.status_code==200 and b"CUST-001" in sample.content
    assert auditor.post("/dbms/sales/request",data={"client_id":other_id,"category":["sales_customers"]}).status_code==403
    assert auditor.post("/dbms/sales/evidence",data={"client_id":other_id,"category":"sales_customers"},
      files={"file":("customer_master.csv",b"customer_id,status,credit_limit\nCUST-001,Active,100\n","text/csv")}).status_code==403
    assert sign_in("cosec").get("/dbms/sales").status_code==403
    help_page=auditor.get("/dbms/sales/help")
    assert help_page.status_code==200
    for anchor in ("overview","objectives-scope","planning","risks-controls","evidence","procedures","investigation","classification","working-papers","findings","report","partner-review","faq","troubleshooting"):
      assert f'id="{anchor}"' in help_page.text
    assert "receipt_invoice_mismatch" in help_page.text and "sales_price_amount_mismatch" in help_page.text
    plan=auditor.post("/dbms/sales/plan",data={"client_id":client_id,"period_start":"2026-01-01","period_end":"2026-12-31",
      "objectives":"Test sales processing and receipt accuracy.","scope":"Orders, fulfilment, invoices and receipts.","criteria":"Synthetic client policy.",
      "risks":"Unsupported sales | High | High | Match invoice to approved order and delivery",
      "audit_programme":"Trace invoices to orders and deliveries.\nReconcile receipts to invoices."})
    assert plan.status_code==303
    assert auditor.post("/dbms/sales/plan",data={"client_id":client_id,"period_start":"2027-01-01","period_end":"2026-01-01",
      "objectives":"x","scope":"x","criteria":"x","risks":"R | Low | Low | C","audit_programme":"Test"}).status_code==422
    root=Path(__file__).resolve().parents[1]/"demo_uploads"/"dbms_sales"
    samples={"sales_customers":"customer_master.csv","sales_orders":"sales_orders.csv","sales_deliveries":"delivery_notes.csv",
      "sales_invoices":"sales_invoices.csv","sales_receipts":"receipts.csv","sales_database_users":"sales_database_users.csv",
      "sales_change_log":"sales_change_log.csv","sales_approvals":"sales_approval_list.csv"}
    for category,name in samples.items():
      response=auditor.post("/dbms/sales/evidence",data={"client_id":client_id,"category":category},
        files={"file":(name,(root/name).read_bytes(),"text/csv")})
      assert response.status_code==303,response.text
    with factory() as session:
      assert len(list(session.scalars(select(DbmsEvidence))))==8
      assert len(list(session.scalars(select(AuditLog).where(AuditLog.event_type=="dbms_sales_evidence_uploaded"))))==8
      assert session.scalar(select(SalesAuditPlan).where(SalesAuditPlan.client_id==client_id)) is not None
      quality=list(session.scalars(select(DbmsEvidence)))
      assert all(item.record_count > 0 for item in quality)
      assert session.scalar(select(DbmsEvidence).where(DbmsEvidence.evidence_category=="sales_invoices")).duplicate_count > 0
    run=auditor.post("/dbms/sales/run",data={"client_id":client_id,"office_start":"09:00","office_end":"18:00","weekdays":["0","1","2","3","4"]})
    assert run.status_code==200 and "duplicate sales invoice number" in run.text.lower()
    assert "duplicate sales invoice number" in run.text.lower()
    assert auditor.post("/dbms/sales/report",data={"client_id":client_id}).status_code==409
    with factory() as session:
      assert len(list(session.scalars(select(SalesAuditException).where(SalesAuditException.client_id==client_id))))>0
      assert session.scalar(select(Draft).where(Draft.draft_type=="dbms_sales_caat_report")) is None


def test_sales_full_investigation_working_paper_finding_report_and_partner_review(tmp_path,monkeypatch):
    factory,sign_in,client_id,_=setup(tmp_path,monkeypatch);auditor,partner=sign_in("auditor"),sign_in("partner")
    plan=auditor.post("/dbms/sales/plan",data={"client_id":client_id,"period_start":"2026-01-01","period_end":"2026-12-31",
      "objectives":"Test Sales transaction accuracy.","scope":"Orders, deliveries, invoices and receipts.","criteria":"Fictional approved revenue and pricing policy.",
      "risks":"Unsupported invoice | High | High | Match invoices to approved orders and delivery",
      "audit_programme":"Match invoices, orders and delivery notes."})
    assert plan.status_code==303
    root=Path(__file__).resolve().parents[1]/"demo_uploads"/"dbms_sales"
    samples={"sales_customers":"customer_master.csv","sales_orders":"sales_orders.csv","sales_deliveries":"delivery_notes.csv",
      "sales_invoices":"sales_invoices.csv","sales_receipts":"receipts.csv","sales_database_users":"sales_database_users.csv",
      "sales_change_log":"sales_change_log.csv","sales_approvals":"sales_approval_list.csv"}
    for category,name in samples.items():
      response=auditor.post("/dbms/sales/evidence",data={"client_id":client_id,"category":category},
        files={"file":(name,(root/name).read_bytes(),"text/csv")})
      assert response.status_code==303
    invalid=auditor.post("/dbms/sales/evidence",data={"client_id":client_id,"category":"sales_orders"},
      files={"file":("bad.csv",b"order_id,wrong\nSO-1,x\n","text/csv")})
    assert invalid.status_code==422
    run=auditor.post("/dbms/sales/run",data={"client_id":client_id,"office_start":"09:00","office_end":"18:00","weekdays":["0","1","2","3","4"]})
    assert run.status_code==200
    with factory() as session:
      exception=session.scalar(select(SalesAuditException).where(SalesAuditException.rule=="duplicate_invoice_number"))
      assert exception and exception.source_document_id
      exception_id=exception.exception_id; source_document_id=exception.source_document_id
    investigation=auditor.post("/dbms/sales/exception/investigate",data={"client_id":client_id,"exception_id":exception_id,
      "classification":"confirmed_control_deficiency","investigation_notes":"Compared duplicate invoice numbers to invoice register.",
      "management_explanation":"Management confirmed a duplicate posting requires correction.","corroborating_document_id":""})
    assert investigation.status_code==303
    with factory() as session:
      other_exception=session.scalar(select(SalesAuditException).where(SalesAuditException.client_id==client_id,
        SalesAuditException.exception_id!=exception_id))
      other_exception_id=other_exception.exception_id
    unresolved=auditor.post("/dbms/sales/exception/investigate",data={"client_id":client_id,"exception_id":other_exception_id,
      "classification":"unresolved_evidence_gap","investigation_notes":"Approval support was not available for this synthetic test."})
    assert unresolved.status_code==303
    assert auditor.post("/dbms/sales/findings/save",data={"client_id":client_id,"exception_id":other_exception_id,
      "title":"Must not be a finding"}).status_code==409
    incomplete=auditor.post("/dbms/sales/working-papers/save",data={"client_id":client_id,"exception_id":exception_id,
      "audit_area":"Revenue","audit_objective":"Test invoices","identified_risk":"Duplicate posting","expected_control":"Unique invoice numbers",
      "procedure_performed":"","test_results":"","auditor_observations":"","investigation_details":"","conclusion":"","conclusion_type":"control_deficiency","submit_for_review":"true"})
    assert incomplete.status_code==422
    paper_response=auditor.post("/dbms/sales/working-papers/save",data={"client_id":client_id,"exception_id":exception_id,
      "audit_area":"Revenue","audit_objective":"Test invoice numbering","identified_risk":"Duplicate invoice may overstate revenue",
      "expected_control":"Unique invoice numbers are reconciled","procedure_performed":"Compared duplicate keys to invoice register and posting log.",
      "population_details":"Synthetic invoice export.","sample_details":"All duplicate-number rows.","test_results":"Duplicate number confirmed.",
      "auditor_observations":"Source register showed two postings.","investigation_details":"Management explanation recorded; correction evidence requested.",
      "conclusion":"Control did not prevent or detect duplicate posting.","conclusion_type":"control_deficiency","submit_for_review":"true"})
    assert paper_response.status_code==303
    with factory() as session:
      paper=session.scalar(select(SalesWorkingPaper).where(SalesWorkingPaper.exception_id==exception_id));assert paper and paper.review_status=="submitted"
      paper_id=paper.id;paper_ref=paper.working_paper_id
    assert partner.get("/approvals").status_code==200
    queue=partner.get("/approvals")
    assert paper_ref in queue.text and exception_id in queue.text and "MYT" in queue.text
    evidence_view=partner.get(f"/documents/{source_document_id}?client_id={client_id}&service_line=audit")
    assert evidence_view.status_code==200
    unassigned_partner=sign_in("unassigned_partner")
    assert paper_ref not in unassigned_partner.get("/approvals").text
    assert unassigned_partner.post(f"/dbms/sales/working-papers/{paper_id}/review",data={"decision":"approved"}).status_code==403
    returned=partner.post(f"/dbms/sales/working-papers/{paper_id}/review",data={"decision":"returned","comments":"Please clarify the posting log source."})
    assert returned.status_code==303
    assert auditor.get(f"/dbms/sales?client_id={client_id}").text.find("Please clarify the posting log source.")>=0
    resubmit=auditor.post("/dbms/sales/working-papers/save",data={"client_id":client_id,"exception_id":exception_id,"paper_id":paper_id,
      "audit_area":"Revenue","audit_objective":"Test invoice numbering","identified_risk":"Duplicate invoice may overstate revenue",
      "expected_control":"Unique invoice numbers are reconciled","procedure_performed":"Compared duplicate keys to invoice register and posting log.",
      "population_details":"Synthetic invoice export.","sample_details":"All duplicate-number rows.","test_results":"Duplicate number confirmed.",
      "auditor_observations":"Source register showed two postings.","investigation_details":"Management explanation recorded.",
      "conclusion":"Control did not prevent or detect duplicate posting.","conclusion_type":"control_deficiency","submit_for_review":"true"})
    assert resubmit.status_code==303
    assert partner.post(f"/dbms/sales/working-papers/{paper_id}/review",data={"decision":"approved","comments":"Reviewed."}).status_code==303
    with factory() as session:
      paper=session.get(SalesWorkingPaper,paper_id);assert paper.review_status=="approved"
      assert len(json.loads(paper.evidence_references_json))==1
    blocked=auditor.post("/dbms/sales/findings/save",data={"client_id":client_id,"exception_id":exception_id,"title":"Duplicate invoice posting"})
    assert blocked.status_code==303
    with factory() as session:
      draft_finding=session.scalar(select(SalesAuditFinding).where(SalesAuditFinding.exception_id==exception_id))
      draft_finding_id=draft_finding.id
    assert auditor.post("/dbms/sales/formal-report",data={"client_id":client_id,"finding_ids":[str(draft_finding_id)]}).status_code==409
    finding=auditor.post("/dbms/sales/findings/save",data={"client_id":client_id,"exception_id":exception_id,
      "finding_row_id":draft_finding_id,
      "title":"Duplicate invoice posting","criteria":"Invoice IDs must be unique.","condition":"Two invoice rows share one number.",
      "cause":"The posting interface accepted a repeated number.","effect":"Revenue and receivables may be overstated.","risk_rating":"High",
      "recommendation":"Enforce unique invoice numbering and reconcile duplicates.","management_response":"Management will investigate and correct the duplicate.",
      "responsible_person":"STAFF-009","target_completion_date":"2027-02-15"})
    assert finding.status_code==303
    with factory() as session:
      formal=session.scalar(select(SalesAuditFinding).where(SalesAuditFinding.exception_id==exception_id));assert formal
      finding_id=formal.id
    report=auditor.post("/dbms/sales/formal-report",data={"client_id":client_id,"finding_ids":[str(finding_id)]})
    assert report.status_code==303
    draft_id=int(re.search(r"draft-(\d+)",report.headers["location"])[1])
    with factory() as session:
      draft=session.get(Draft,draft_id);assert "Working paper: " in draft.content and "Criteria:" in draft.content
      assert len(list(session.scalars(select(DraftCitation).where(DraftCitation.draft_id==draft_id))))==1
    with factory.begin() as session:
      assigned=session.scalar(select(Engagement).where(Engagement.user_id==session.scalar(select(User.id).where(User.username=="partner")),
        Engagement.client_id==client_id,Engagement.service_line=="audit"))
      session.delete(assigned)
    rejected_unassigned=auditor.post(f"/drafts/{draft_id}/submit")
    assert rejected_unassigned.status_code==409
    with factory() as session:
      assert session.get(Draft,draft_id).status=="draft"
    with factory.begin() as session:
      partner_user=session.scalar(select(User).where(User.username=="partner"))
      session.add(Engagement(user_id=partner_user.id,client_id=client_id,service_line="audit"))
    submitted=auditor.post(f"/drafts/{draft_id}/submit")
    assert submitted.status_code==303 and "notice=sales_report_submitted" in submitted.headers["location"]
    assert "submitted to the assigned partner" in auditor.get(submitted.headers["location"].split("#")[0]).text
    with factory() as session:
      persisted=session.get(Draft,draft_id)
      assert persisted.status=="submitted" and persisted.draft_type=="dbms_sales_caat_report"
      first_version=session.scalar(select(ReportVersion).where(ReportVersion.draft_id==draft_id,ReportVersion.number==1))
      assert first_version and first_version.submitted_at and first_version.citations
      submit_log=session.scalar(select(AuditLog).where(AuditLog.event_type=="draft_submitted",AuditLog.metadata_json.contains(str(draft_id))))
      assert submit_log and submit_log.actor_user_id==persisted.prepared_by
      submit_meta=json.loads(submit_log.metadata_json)
      assert submit_meta["client_id"]==client_id and submit_meta["service_line"]=="audit" and submit_meta["assigned_partner_id"]
    partner_queue=partner.get("/approvals")
    assert partner_queue.status_code==200 and 'id="sales-findings-reports"' in partner_queue.text
    assert f"Sales findings report #{draft_id}" in partner_queue.text and "Working paper:" in partner_queue.text
    assert "[D" in partner_queue.text
    assert f"Sales findings report #{draft_id}" not in unassigned_partner.get("/approvals").text
    assert unassigned_partner.post(f"/drafts/{draft_id}/review",data={"version":"1"}).status_code==403
    assert auditor.get(f"/drafts/{draft_id}/export").status_code==409
    assert partner.post(f"/drafts/{draft_id}/review",data={"version":"1"}).status_code==303
    returned_report=partner.post(f"/drafts/{draft_id}/reject",data={"version":"1","comments":"Clarify the supporting invoice register."})
    assert returned_report.status_code==303
    revised_content=f"Sales finding and invoice register trace revised after review [D{source_document_id}:C0]"
    assert auditor.post(f"/drafts/{draft_id}/revise",data={"content":revised_content}).status_code==303
    assert auditor.post(f"/drafts/{draft_id}/submit").status_code==303
    assert partner.post(f"/drafts/{draft_id}/review",data={"version":"2"}).status_code==303
    assert partner.post(f"/drafts/{draft_id}/approve",data={"version":"2"}).status_code==303
    with factory() as session:
      assert session.get(Draft,draft_id).status=="approved"
      assert session.get(SalesAuditFinding,finding_id).report_draft_id==draft_id
      versions=list(session.scalars(select(ReportVersion).where(ReportVersion.draft_id==draft_id).order_by(ReportVersion.number)))
      assert [version.number for version in versions]==[1,2]
      assert all(version.submitted_at and version.citations for version in versions)
      approvals=list(session.scalars(select(Approval).where(Approval.draft_id==draft_id).order_by(Approval.id)))
      assert [record.decision for record in approvals]==["under_review","rejected","under_review","approved"]
      assert approvals[1].comments=="Clarify the supporting invoice register."
    exported=auditor.get(f"/drafts/{draft_id}/export")
    assert exported.status_code==200 and b"Sales finding and invoice register trace revised" in exported.content



def test_sales_generic_duplicate_and_incomplete_records_are_reported_once():
    evidence={"sales_orders":csv(("order_id","customer_id","quantity","unit_price","amount","discount","created_by"),
      ("SO-1","C-1","1","10","10","0","STAFF-001"),
      ("SO-1","C-1","1","10","10","0","STAFF-001"),
      ("SO-1","C-1","1","10","10","0","STAFF-001"),
      ("SO-2","","1","10","10","0","STAFF-002"))}
    findings=run_sales_caats(evidence)
    assert sum(item.rule=="duplicate_record" for item in findings)==1
    assert sum(item.rule=="incomplete_record" for item in findings)==1


def test_sales_remaining_rules_and_clean_comparison():
    positives = {
      "sales_orders": csv(("order_id","customer_id"),("SO-1","C-1")),
      "sales_invoices": csv(("invoice_number","order_id","delivery_id","customer_id","quantity","unit_price","amount","discount","created_by"),
        ("","SO-X","DN-X","C-1","1","10","10","0","STAFF-001")),
      "sales_change_log": csv(("change_id","changed_at","changed_by","record_type","record_id","field","old_value","new_value"),
        ("CHG-1","bad-time","STAFF-001","Customer","C-1","discount","0","5")),
    }
    positive_rules = rules(positives)
    assert {"incomplete_columns","missing_invoice_number","invoice_missing_order_delivery","invalid_change_timestamp"} <= positive_rules

    clean = {
      "sales_customers": csv(("customer_id","status","credit_limit"),("C-1","Active","500")),
      "sales_orders": csv(("order_id","customer_id","quantity","unit_price","amount","discount","created_by"),
        ("SO-1","C-1","2","10","20","0","STAFF-001")),
      "sales_deliveries": csv(("delivery_id","order_id","quantity"),("DN-1","SO-1","2")),
      "sales_invoices": csv(("invoice_number","order_id","delivery_id","customer_id","quantity","unit_price","amount","discount","created_by"),
        ("INV-1","SO-1","DN-1","C-1","2","10","20","0","STAFF-001")),
      "sales_receipts": csv(("receipt_id","invoice_number","amount","received_at","received_by"),
        ("REC-1","INV-1","20","2026-12-01T10:00:00","STAFF-002")),
      "sales_database_users": csv(("db_user_id","staff_id","status","staff_status"),("DB-1","STAFF-001","Active","Active")),
      "sales_change_log": csv(("change_id","changed_at","changed_by","record_type","record_id","field","old_value","new_value"),
        ("CHG-1","2026-12-01T10:00:00","STAFF-001","Customer","C-1","phone","old","new")),
      "sales_approvals": csv(("transaction_id","approver_id","decision"),("CHG-1","STAFF-002","Approved")),
    }
    clean_rules = rules(clean)
    assert not {"incomplete_columns","incomplete_record","duplicate_record","duplicate_invoice_number",
      "missing_invoice_number","invoice_missing_order_delivery","sales_price_amount_mismatch",
      "invalid_change_timestamp","out_of_hours_change","sales_change_without_approval",
      "receipt_invoice_mismatch","resigned_active_access"} & clean_rules
