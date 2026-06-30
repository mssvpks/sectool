"""Email service using stored SMTP config."""
import smtplib
from email.message import EmailMessage

from sqlalchemy.orm import Session

from app.crypto_utils import decrypt
from app.cis_report import render_html, render_pdf
from app.models import CisAudit, CisHost, SmtpConfig


def _get_smtp(db: Session) -> SmtpConfig:
    cfg = db.query(SmtpConfig).order_by(SmtpConfig.id.desc()).first()
    if not cfg:
        raise RuntimeError("SMTP is not configured. Configure SMTP in Administration → SMTP.")
    return cfg


def _send(
    db: Session,
    to_address: str,
    subject: str,
    body_text: str,
    body_html: str | None = None,
    attachments: list | None = None,
):
    cfg = _get_smtp(db)
    password = decrypt(cfg.smtp_password_encrypted)

    msg = EmailMessage()
    msg["From"] = cfg.from_address
    msg["To"] = to_address
    msg["Subject"] = subject
    msg.set_content(body_text)
    if body_html:
        msg.add_alternative(body_html, subtype="html")
    if attachments:
        for filename, content, mime in attachments:
            maintype, subtype = mime.split("/", 1)
            msg.add_attachment(content, maintype=maintype, subtype=subtype, filename=filename)

    if cfg.use_tls:
        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=30) as s:
            s.ehlo()
            s.starttls()
            s.ehlo()
            s.login(cfg.smtp_username, password)
            s.send_message(msg)
    else:
        with smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=30) as s:
            s.login(cfg.smtp_username, password)
            s.send_message(msg)


def send_test_email(db: Session, to_address: str):
    _send(
        db, to_address,
        subject="SecTool — SMTP test",
        body_text="This is a test email from SecTool. SMTP is configured correctly.",
        body_html="<p>This is a test email from <b>SecTool</b>. SMTP is configured correctly.</p>",
    )


def send_audit_report_email(audit_id: int, to_address: str, db: Session):
    audit = db.query(CisAudit).filter(CisAudit.id == audit_id).first()
    if not audit:
        raise RuntimeError(f"Audit {audit_id} not found")
    host = db.query(CisHost).filter(CisHost.id == audit.host_id).first()

    subject = f"[SecTool CIS] Report — {host.name} — {audit.passed}/{audit.total} passed ({audit.score_pct}%)"
    body_text = (
        f"CIS Audit Report\n"
        f"Host: {host.name} ({host.hostname})\n"
        f"Audit ID: #{audit.id}\n"
        f"Finished: {audit.finished_at}\n"
        f"Total: {audit.total} | Passed: {audit.passed} | Failed: {audit.failed} | Warnings: {audit.warned}\n"
        f"Score: {audit.score_pct}%\n"
    )
    html_body = render_html(audit_id, db)
    pdf_bytes = render_pdf(audit_id, db)
    attachments = [
        (f"cis_audit_{host.name}_{audit.id}.pdf", pdf_bytes, "application/pdf"),
        (f"cis_audit_{host.name}_{audit.id}.html", html_body.encode("utf-8"), "text/html"),
    ]
    _send(db, to_address, subject, body_text, body_html=html_body, attachments=attachments)
