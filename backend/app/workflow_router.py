"""GRC Workflow engine, Business Continuity, and Vendor Questionnaires."""
import json
import logging
import traceback
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import SessionLocal, get_db
from app.models import (
    BcpPlan, BcpScenario, Incident, User, VendorQuestionnaire,
    WebhookConfig, WorkflowInstance, WorkflowTemplate,
)
from app.security import current_user, require_role

router = APIRouter(prefix="/api/workflow", tags=["Workflow"])
logger = logging.getLogger(__name__)
_analyst = require_role("Admin", "Analyst")
_admin = require_role("Admin")

# ── Standard questionnaire template ──────────────────────────────────────────
_STD_QUESTIONS = [
    {"id": 1, "category": "Data Security", "question": "Does the vendor encrypt data at rest?", "max_score": 5},
    {"id": 2, "category": "Data Security", "question": "Does the vendor encrypt data in transit (TLS 1.2+)?", "max_score": 5},
    {"id": 3, "category": "Data Security", "question": "Does the vendor have a documented data retention and deletion policy?", "max_score": 5},
    {"id": 4, "category": "Access Control", "question": "Does the vendor enforce multi-factor authentication for privileged accounts?", "max_score": 5},
    {"id": 5, "category": "Access Control", "question": "Does the vendor have a least-privilege access policy?", "max_score": 5},
    {"id": 6, "category": "Access Control", "question": "Are access logs retained and reviewed regularly?", "max_score": 5},
    {"id": 7, "category": "Incident Response", "question": "Does the vendor have a documented incident response plan?", "max_score": 5},
    {"id": 8, "category": "Incident Response", "question": "Will the vendor notify customers of breaches within 72 hours?", "max_score": 5},
    {"id": 9, "category": "Compliance", "question": "Does the vendor hold relevant certifications (ISO 27001, SOC 2, PCI DSS)?", "max_score": 5},
    {"id": 10, "category": "Compliance", "question": "Has the vendor undergone a third-party penetration test in the last 12 months?", "max_score": 5},
    {"id": 11, "category": "Business Continuity", "question": "Does the vendor have a documented BCP/DRP?", "max_score": 5},
    {"id": 12, "category": "Business Continuity", "question": "Has the BCP been tested within the last 12 months?", "max_score": 5},
    {"id": 13, "category": "Subprocessors", "question": "Does the vendor disclose and manage sub-processors?", "max_score": 5},
    {"id": 14, "category": "Subprocessors", "question": "Are sub-processors held to equivalent security standards?", "max_score": 5},
    {"id": 15, "category": "Vulnerability Management", "question": "Does the vendor have a vulnerability disclosure program?", "max_score": 5},
    {"id": 16, "category": "Vulnerability Management", "question": "Are critical patches applied within 30 days of release?", "max_score": 5},
    {"id": 17, "category": "Physical Security", "question": "Are data centers ISO 27001 or SOC 2 certified?", "max_score": 5},
    {"id": 18, "category": "Physical Security", "question": "Is physical access to systems logged and controlled?", "max_score": 5},
    {"id": 19, "category": "Personnel", "question": "Does the vendor perform background checks on employees with data access?", "max_score": 5},
    {"id": 20, "category": "Personnel", "question": "Is security awareness training conducted at least annually?", "max_score": 5},
]


# ── Workflow Templates ────────────────────────────────────────────────────────

@router.get("/templates")
def list_templates(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    templates = db.scalars(
        select(WorkflowTemplate).where(WorkflowTemplate.organization_id == user.organization_id)
    ).all()
    return [_tmpl_out(t) for t in templates]


@router.post("/templates", status_code=201)
def create_template(payload: dict, db: Session = Depends(get_db), user: User = Depends(_admin)):
    t = WorkflowTemplate(
        organization_id=user.organization_id,
        name=payload["name"],
        description=payload.get("description"),
        trigger_type=payload.get("trigger_type", "manual"),
        steps_json=json.dumps(payload.get("steps", [])),
        created_by=user.email,
    )
    db.add(t)
    db.commit()
    db.refresh(t)
    return _tmpl_out(t)


@router.delete("/templates/{tmpl_id}", status_code=204)
def delete_template(tmpl_id: int, db: Session = Depends(get_db), user: User = Depends(_admin)):
    t = db.get(WorkflowTemplate, tmpl_id)
    if not t or t.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(t)
    db.commit()


# ── Workflow Instances ────────────────────────────────────────────────────────

@router.get("/instances")
def list_instances(status: str | None = None, limit: int = 100,
                   db: Session = Depends(get_db), user: User = Depends(_analyst)):
    q = select(WorkflowInstance).where(WorkflowInstance.organization_id == user.organization_id)
    if status:
        q = q.where(WorkflowInstance.status == status)
    instances = db.scalars(q.order_by(WorkflowInstance.started_at.desc()).limit(limit)).all()
    return [_inst_out(i) for i in instances]


@router.get("/instances/{inst_id}")
def get_instance(inst_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    inst = db.get(WorkflowInstance, inst_id)
    if not inst or inst.organization_id != user.organization_id:
        raise HTTPException(404)
    out = _inst_out(inst)
    # Enrich with template name and current step detail
    if inst.template_id:
        tmpl = db.get(WorkflowTemplate, inst.template_id)
        if tmpl:
            out["template_name"] = tmpl.name
            template_steps = json.loads(tmpl.steps_json or "[]")
            if 0 <= inst.current_step < len(template_steps):
                out["current_step_detail"] = template_steps[inst.current_step]
            else:
                out["current_step_detail"] = None
    return out


@router.post("/instances", status_code=201)
def create_instance(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    template_id = payload.get("template_id")
    steps = []
    if template_id:
        tmpl = db.get(WorkflowTemplate, template_id)
        if tmpl:
            steps = json.loads(tmpl.steps_json or "[]")

    steps_state = [
        {"step": i, "name": s.get("name", f"Step {i+1}"), "assignee": s.get("assignee_role", ""),
         "instructions": s.get("instructions", ""), "sla_hours": s.get("sla_hours", 24),
         "status": "pending", "comment": "", "completed_at": None}
        for i, s in enumerate(steps)
    ]

    sla_hours = sum(s.get("sla_hours", 24) for s in steps) or 72
    inst = WorkflowInstance(
        organization_id=user.organization_id,
        template_id=template_id,
        title=payload["title"],
        trigger_type=payload.get("trigger_type", "manual"),
        trigger_ref=payload.get("trigger_ref"),
        steps_state_json=json.dumps(steps_state),
        current_step=0,
        created_by=user.email,
        due_at=datetime.now(timezone.utc) + timedelta(hours=sla_hours),
    )
    db.add(inst)
    db.commit()
    db.refresh(inst)
    _send_step_notification(inst, 0, db)
    return _inst_out(inst)


@router.post("/instances/{inst_id}/start")
def start_workflow(inst_id: int, background_tasks: BackgroundTasks,
                   db: Session = Depends(get_db), user: User = Depends(_analyst)):
    """Start execution from step 0, running all automated steps."""
    inst = db.get(WorkflowInstance, inst_id)
    if not inst or inst.organization_id != user.organization_id:
        raise HTTPException(404)
    if inst.status in ("completed", "failed"):
        raise HTTPException(400, f"Workflow already {inst.status}")

    inst.current_step = 0
    inst.status = "running"
    inst.last_error = None
    db.commit()

    background_tasks.add_task(_execute_current_step, inst_id, inst.organization_id)
    db.refresh(inst)
    return _inst_out(inst)


@router.post("/instances/{inst_id}/advance")
def advance_workflow(inst_id: int, payload: dict, background_tasks: BackgroundTasks,
                     db: Session = Depends(get_db), user: User = Depends(_analyst)):
    """Mark the current step done (with optional comment/action) and execute the next step."""
    inst = db.get(WorkflowInstance, inst_id)
    if not inst or inst.organization_id != user.organization_id:
        raise HTTPException(404)
    if inst.status not in ("active", "running", "pending"):
        raise HTTPException(400, f"Workflow is not active (status={inst.status})")

    steps_state = json.loads(inst.steps_state_json or "[]")
    current = inst.current_step

    if current < len(steps_state):
        steps_state[current]["status"] = payload.get("action", "approved")
        steps_state[current]["comment"] = payload.get("comment", "")
        steps_state[current]["completed_by"] = user.email
        steps_state[current]["completed_at"] = datetime.now(timezone.utc).isoformat()

    if payload.get("action") == "rejected":
        inst.status = "cancelled"
        inst.steps_state_json = json.dumps(steps_state)
        db.commit()
        return _inst_out(inst)

    next_step = current + 1
    if next_step >= len(steps_state):
        inst.status = "completed"
        inst.completed_at = datetime.now(timezone.utc)
        inst.steps_state_json = json.dumps(steps_state)
        db.commit()
        return _inst_out(inst)

    inst.current_step = next_step
    steps_state[next_step]["status"] = "in_progress"
    inst.status = "running"
    inst.last_error = None
    inst.steps_state_json = json.dumps(steps_state)
    db.commit()

    background_tasks.add_task(_execute_current_step, inst_id, inst.organization_id)
    db.refresh(inst)
    return _inst_out(inst)


# ── Step Execution Engine ─────────────────────────────────────────────────────

def _execute_current_step(inst_id: int, organization_id: int) -> None:
    """Background task: execute the current template step for the given instance."""
    db = SessionLocal()
    try:
        inst = db.get(WorkflowInstance, inst_id)
        if not inst:
            return

        # Load template steps (execution definitions)
        if not inst.template_id:
            # No template — nothing to auto-execute; mark active for manual advance
            inst.status = "active"
            db.commit()
            return

        tmpl = db.get(WorkflowTemplate, inst.template_id)
        if not tmpl:
            inst.status = "active"
            db.commit()
            return

        template_steps = json.loads(tmpl.steps_json or "[]")
        step_index = inst.current_step

        if step_index >= len(template_steps):
            # All steps done
            inst.status = "completed"
            inst.completed_at = datetime.now(timezone.utc)
            db.commit()
            return

        step = template_steps[step_index]
        step_type = step.get("type", "").lower()
        step_name = step.get("name", f"Step {step_index + 1}")
        params = step.get("params", {})

        logger.info("Executing workflow %d step %d type=%s name=%s", inst_id, step_index, step_type, step_name)

        try:
            if step_type == "notify":
                _exec_notify(inst, step, params, organization_id, db)
            elif step_type == "create_ticket":
                _exec_create_ticket(inst, step, params, organization_id, db)
            elif step_type == "email":
                _exec_email(inst, step, params, db)
            elif step_type == "update_status":
                _exec_update_status(inst, step, params, db)
            else:
                logger.info("Workflow %d: unknown step type %r — skipping", inst_id, step_type)

            # Mark step completed in steps_state
            steps_state = json.loads(inst.steps_state_json or "[]")
            if step_index < len(steps_state):
                steps_state[step_index]["status"] = "completed"
                steps_state[step_index]["completed_at"] = datetime.now(timezone.utc).isoformat()
                inst.steps_state_json = json.dumps(steps_state)

            # Advance to next step or mark completed
            next_index = step_index + 1
            if next_index >= len(template_steps):
                inst.status = "completed"
                inst.completed_at = datetime.now(timezone.utc)
                logger.info("Workflow %d completed all %d steps", inst_id, len(template_steps))
            else:
                inst.current_step = next_index
                inst.status = "active"
                steps_state = json.loads(inst.steps_state_json or "[]")
                if next_index < len(steps_state):
                    steps_state[next_index]["status"] = "in_progress"
                    inst.steps_state_json = json.dumps(steps_state)
                logger.info("Workflow %d advanced to step %d, awaiting next advance", inst_id, next_index)
                _send_step_notification(inst, next_index, db)

            db.commit()

        except Exception as exc:
            logger.error("Workflow %d step %d failed: %s", inst_id, step_index, exc)
            logger.debug(traceback.format_exc())
            inst.status = "failed"
            inst.last_error = f"Step {step_index} ({step_name}): {exc}"
            db.commit()

    except Exception as exc:
        logger.error("Workflow execution task crashed for inst %d: %s", inst_id, exc)
        try:
            inst = db.get(WorkflowInstance, inst_id)
            if inst:
                inst.status = "failed"
                inst.last_error = str(exc)
                db.commit()
        except Exception:
            pass
    finally:
        db.close()


def _exec_notify(inst: WorkflowInstance, step: dict, params: dict,
                 organization_id: int, db: Session) -> None:
    """POST to all enabled webhook URLs for the org with the step params as body."""
    from app.notification_service import send_webhook, _decrypt_secret
    webhooks = db.scalars(
        select(WebhookConfig).where(
            WebhookConfig.organization_id == organization_id,
            WebhookConfig.enabled.is_(True),
        )
    ).all()

    if not webhooks:
        logger.info("Workflow notify step: no webhooks configured for org %d", organization_id)
        return

    payload = {
        "event": "workflow_notify",
        "workflow_id": inst.id,
        "workflow_title": inst.title,
        "step_name": step.get("name", ""),
        **params,
    }
    for wh in webhooks:
        secret = _decrypt_secret(wh.secret)
        send_webhook(wh.url, payload, secret)
        logger.info("Workflow %d notify sent to %s", inst.id, wh.url)


def _exec_create_ticket(inst: WorkflowInstance, step: dict, params: dict,
                        organization_id: int, db: Session) -> None:
    """Create a new Incident record from step params."""
    title = params.get("title") or f"[Workflow] {inst.title}"
    severity = params.get("severity", "medium").capitalize()
    description = params.get("description") or f"Auto-created by workflow '{inst.title}' step '{step.get('name', '')}'"

    ticket = Incident(
        organization_id=organization_id,
        title=title,
        severity=severity,
        status="Open",
        owner="SOC",
        summary=description,
    )
    db.add(ticket)
    db.flush()  # get the id without committing yet
    logger.info("Workflow %d created incident #%d: %s", inst.id, ticket.id, title)


def _exec_email(inst: WorkflowInstance, step: dict, params: dict, db: Session) -> None:
    """Send an email via the configured SMTP, or log if not configured."""
    from app.notification_service import send_alert_email
    subject = params.get("subject") or f"Workflow: {inst.title} — {step.get('name', '')}"
    body = params.get("body") or (
        f"Workflow: {inst.title}\n"
        f"Step: {step.get('name', '')}\n"
        f"Trigger: {inst.trigger_ref or inst.trigger_type}\n"
    )
    to_email = params.get("to") or params.get("email")
    send_alert_email(subject=subject, body=body, to_email=to_email)
    logger.info("Workflow %d email step executed: subject=%s", inst.id, subject)


def _exec_update_status(inst: WorkflowInstance, step: dict, params: dict, db: Session) -> None:
    """Update the instance's own status/step fields from params."""
    if "status" in params:
        new_status = params["status"]
        # Guard against completing or failing via this step — those are controlled by the engine
        if new_status not in ("active", "running", "escalated"):
            logger.info("Workflow %d update_status step: ignoring restricted status %r", inst.id, new_status)
        else:
            inst.status = new_status
    if "current_step" in params:
        inst.current_step = int(params["current_step"])
    logger.info("Workflow %d update_status step applied params=%s", inst.id, params)


def _send_step_notification(inst: WorkflowInstance, step_index: int, db):
    try:
        steps_state = json.loads(inst.steps_state_json or "[]")
        if step_index >= len(steps_state):
            return
        step = steps_state[step_index]
        from app.notification_service import send_alert_email
        send_alert_email(
            subject=f"Workflow Action Required: {inst.title} — Step {step_index + 1}: {step.get('name', '')}",
            body=(
                f"Workflow: {inst.title}\n"
                f"Step {step_index + 1}: {step.get('name', '')}\n"
                f"Assignee: {step.get('assignee', 'N/A')}\n"
                f"Instructions: {step.get('instructions', '')}\n"
                f"SLA: {step.get('sla_hours', 24)} hours\n"
                f"Due by: {inst.due_at}\n"
            ),
        )
    except Exception:
        pass


# ── Business Continuity Plans ─────────────────────────────────────────────────

@router.get("/bcp")
def list_bcp_plans(db: Session = Depends(get_db), user: User = Depends(_analyst)):
    plans = db.scalars(
        select(BcpPlan).where(BcpPlan.organization_id == user.organization_id)
    ).all()
    return [_bcp_out(p) for p in plans]


@router.post("/bcp", status_code=201)
def create_bcp_plan(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    p = BcpPlan(
        organization_id=user.organization_id,
        name=payload["name"],
        scope=payload.get("scope"),
        plan_type=payload.get("plan_type", "BCP"),
        rto_hours=payload.get("rto_hours"),
        rpo_hours=payload.get("rpo_hours"),
        status=payload.get("status", "Draft"),
        owner=payload.get("owner"),
        critical_assets_json=json.dumps(payload.get("critical_assets", [])),
        recovery_steps_json=json.dumps(payload.get("recovery_steps", [])),
        created_by=user.email,
    )
    db.add(p)
    db.commit()
    db.refresh(p)
    return _bcp_out(p)


@router.patch("/bcp/{plan_id}")
def update_bcp_plan(plan_id: int, payload: dict,
                    db: Session = Depends(get_db), user: User = Depends(_analyst)):
    p = db.get(BcpPlan, plan_id)
    if not p or p.organization_id != user.organization_id:
        raise HTTPException(404)
    for field in ("name", "scope", "plan_type", "rto_hours", "rpo_hours", "status", "owner"):
        if field in payload:
            setattr(p, field, payload[field])
    if "critical_assets" in payload:
        p.critical_assets_json = json.dumps(payload["critical_assets"])
    if "recovery_steps" in payload:
        p.recovery_steps_json = json.dumps(payload["recovery_steps"])
    if payload.get("mark_tested"):
        p.last_tested = datetime.now(timezone.utc)
    db.commit()
    return _bcp_out(p)


@router.delete("/bcp/{plan_id}", status_code=204)
def delete_bcp_plan(plan_id: int, db: Session = Depends(get_db), user: User = Depends(_admin)):
    p = db.get(BcpPlan, plan_id)
    if not p or p.organization_id != user.organization_id:
        raise HTTPException(404)
    db.delete(p)
    db.commit()


@router.get("/bcp/{plan_id}/scenarios")
def list_scenarios(plan_id: int, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    plan = db.get(BcpPlan, plan_id)
    if not plan or plan.organization_id != user.organization_id:
        raise HTTPException(404)
    scenarios = db.scalars(select(BcpScenario).where(BcpScenario.plan_id == plan_id)).all()
    return [_scenario_out(s) for s in scenarios]


@router.post("/bcp/{plan_id}/scenarios", status_code=201)
def create_scenario(plan_id: int, payload: dict,
                    db: Session = Depends(get_db), user: User = Depends(_analyst)):
    plan = db.get(BcpPlan, plan_id)
    if not plan or plan.organization_id != user.organization_id:
        raise HTTPException(404)
    s = BcpScenario(
        plan_id=plan_id,
        name=payload["name"],
        scenario_type=payload.get("scenario_type", "ransomware"),
        description=payload.get("description"),
        impact=payload.get("impact", "High"),
        probability=payload.get("probability", "Medium"),
        recovery_procedure=payload.get("recovery_procedure"),
    )
    db.add(s)
    db.commit()
    db.refresh(s)
    return _scenario_out(s)


# ── Vendor Questionnaires ─────────────────────────────────────────────────────

@router.get("/questionnaires")
def list_questionnaires(vendor_id: int | None = None,
                        db: Session = Depends(get_db), user: User = Depends(_analyst)):
    q = select(VendorQuestionnaire)
    if vendor_id:
        q = q.where(VendorQuestionnaire.vendor_id == vendor_id)
    items = db.scalars(q.order_by(VendorQuestionnaire.created_at.desc()).limit(100)).all()
    return [_quest_out(q_) for q_ in items]


@router.post("/questionnaires", status_code=201)
def create_questionnaire(payload: dict, db: Session = Depends(get_db), user: User = Depends(_analyst)):
    questions = payload.get("questions") or [dict(q, answer=None, score=None) for q in _STD_QUESTIONS]
    q = VendorQuestionnaire(
        vendor_id=payload["vendor_id"],
        template_name=payload.get("template_name", "Standard Security Assessment"),
        status="draft",
        max_score=sum(q_.get("max_score", 5) for q_ in questions),
        questions_json=json.dumps(questions),
        created_by=user.email,
    )
    db.add(q)
    db.commit()
    db.refresh(q)
    return _quest_out(q)


@router.patch("/questionnaires/{quest_id}")
def update_questionnaire(quest_id: int, payload: dict,
                         db: Session = Depends(get_db), user: User = Depends(_analyst)):
    q = db.get(VendorQuestionnaire, quest_id)
    if not q:
        raise HTTPException(404)

    if "responses" in payload:
        questions = json.loads(q.questions_json or "[]")
        responses: dict = payload["responses"]  # {question_id: {answer, score}}
        for question in questions:
            qid = str(question.get("id"))
            if qid in responses:
                question["answer"] = responses[qid].get("answer")
                question["score"] = responses[qid].get("score")
        q.questions_json = json.dumps(questions)
        q.score = sum(int(qu.get("score") or 0) for qu in questions)

    if "status" in payload:
        q.status = payload["status"]
        if payload["status"] == "sent":
            q.sent_at = datetime.now(timezone.utc)
        elif payload["status"] == "completed":
            q.completed_at = datetime.now(timezone.utc)
        elif payload["status"] == "reviewed":
            q.reviewed_by = user.email

    db.commit()
    return _quest_out(q)


# ── Helpers ───────────────────────────────────────────────────────────────────

def _tmpl_out(t: WorkflowTemplate) -> dict:
    return {
        "id": t.id, "name": t.name, "description": t.description,
        "trigger_type": t.trigger_type,
        "steps": json.loads(t.steps_json or "[]"),
        "created_by": t.created_by,
        "created_at": t.created_at.isoformat() if t.created_at else None,
    }


def _inst_out(i: WorkflowInstance) -> dict:
    return {
        "id": i.id, "title": i.title, "template_id": i.template_id,
        "trigger_type": i.trigger_type, "trigger_ref": i.trigger_ref,
        "status": i.status, "current_step": i.current_step,
        "steps_state": json.loads(i.steps_state_json or "[]"),
        "last_error": i.last_error,
        "created_by": i.created_by,
        "started_at": i.started_at.isoformat() if i.started_at else None,
        "due_at": i.due_at.isoformat() if i.due_at else None,
        "completed_at": i.completed_at.isoformat() if i.completed_at else None,
    }


def _bcp_out(p: BcpPlan) -> dict:
    return {
        "id": p.id, "name": p.name, "scope": p.scope, "plan_type": p.plan_type,
        "rto_hours": p.rto_hours, "rpo_hours": p.rpo_hours, "status": p.status,
        "owner": p.owner,
        "critical_assets": json.loads(p.critical_assets_json or "[]"),
        "recovery_steps": json.loads(p.recovery_steps_json or "[]"),
        "last_tested": p.last_tested.isoformat() if p.last_tested else None,
        "next_test_date": p.next_test_date.isoformat() if p.next_test_date else None,
        "created_by": p.created_by,
        "created_at": p.created_at.isoformat() if p.created_at else None,
    }


def _scenario_out(s: BcpScenario) -> dict:
    return {
        "id": s.id, "plan_id": s.plan_id, "name": s.name,
        "scenario_type": s.scenario_type, "description": s.description,
        "impact": s.impact, "probability": s.probability,
        "recovery_procedure": s.recovery_procedure,
        "created_at": s.created_at.isoformat() if s.created_at else None,
    }


def _quest_out(q: VendorQuestionnaire) -> dict:
    return {
        "id": q.id, "vendor_id": q.vendor_id, "template_name": q.template_name,
        "status": q.status, "score": q.score, "max_score": q.max_score,
        "score_pct": round(100 * q.score / q.max_score, 1) if q.score and q.max_score else None,
        "questions": json.loads(q.questions_json or "[]"),
        "sent_at": q.sent_at.isoformat() if q.sent_at else None,
        "completed_at": q.completed_at.isoformat() if q.completed_at else None,
        "reviewed_by": q.reviewed_by, "created_by": q.created_by,
        "created_at": q.created_at.isoformat() if q.created_at else None,
    }
