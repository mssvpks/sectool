"""Notification service — email, generic webhooks, and Slack-formatted alerts."""
import hashlib
import hmac
import json
import logging
import smtplib
import time
import urllib.request
from email.mime.text import MIMEText

logger = logging.getLogger(__name__)

_SEVERITY_EMOJI = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🟢"}
_SEVERITY_COLOR = {"Critical": "#8B0000", "High": "#dc2626", "Medium": "#d97706", "Low": "#16a34a"}


def _smtp_settings():
    try:
        from app.database import SessionLocal
        from app.models import SmtpConfig
        from app.crypto_utils import decrypt
        db = SessionLocal()
        try:
            cfg = db.query(SmtpConfig).first()
            if cfg and cfg.smtp_host:
                pw = decrypt(cfg.smtp_password_encrypted) if cfg.smtp_password_encrypted else ""
                return cfg, pw
        finally:
            db.close()
    except Exception:
        pass
    return None, None


def _webhook_configs(organization_id: int, severity: str):
    try:
        from app.database import SessionLocal
        from app.models import WebhookConfig
        db = SessionLocal()
        try:
            configs = db.query(WebhookConfig).filter(
                WebhookConfig.organization_id == organization_id,
                WebhookConfig.enabled.is_(True),
            ).all()
            matched = []
            for c in configs:
                if severity == "Critical" and c.notify_critical:
                    matched.append(c)
                elif severity == "High" and c.notify_high:
                    matched.append(c)
                elif severity == "Medium" and c.notify_medium:
                    matched.append(c)
            return matched
        finally:
            db.close()
    except Exception:
        return []


def _is_slack_url(url: str) -> bool:
    return "hooks.slack.com" in url or "slack.com/services" in url


def _slack_payload(title: str, severity: str, details: str, asset_hostname: str) -> dict:
    """Build Slack Block Kit payload for an alert."""
    emoji = _SEVERITY_EMOJI.get(severity, "⚪")
    color = _SEVERITY_COLOR.get(severity, "#64748b")
    return {
        "attachments": [
            {
                "color": color,
                "blocks": [
                    {
                        "type": "header",
                        "text": {"type": "plain_text", "text": f"{emoji} {severity} Alert: {title}"},
                    },
                    {
                        "type": "section",
                        "fields": [
                            {"type": "mrkdwn", "text": f"*Asset:*\n{asset_hostname}"},
                            {"type": "mrkdwn", "text": f"*Severity:*\n{severity}"},
                        ],
                    },
                    {
                        "type": "section",
                        "text": {"type": "mrkdwn", "text": f"*Details:*\n{details}"},
                    },
                    {
                        "type": "context",
                        "elements": [{"type": "mrkdwn", "text": f"SecTool · {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}"}],
                    },
                ],
            }
        ]
    }


def send_alert_email(subject: str, body: str, to_email: str | None = None) -> None:
    cfg, pw = _smtp_settings()
    if not cfg:
        return
    recipient = to_email or cfg.from_address
    try:
        msg = MIMEText(body, "plain")
        msg["Subject"] = f"[SecTool Alert] {subject}"
        msg["From"] = cfg.from_address
        msg["To"] = recipient
        if cfg.use_tls:
            server = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=10)
        else:
            server = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=10)
            server.starttls()
        if cfg.smtp_username:
            server.login(cfg.smtp_username, pw)
        server.sendmail(cfg.from_address, [recipient], msg.as_string())
        server.quit()
        logger.info("Alert email sent to %s: %s", recipient, subject)
    except Exception as exc:
        logger.warning("Failed to send alert email: %s", exc)


def send_webhook(url: str, payload: dict, secret: str | None = None) -> None:
    try:
        data = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json", "User-Agent": "SecTool-Webhook/1.0"}
        if secret:
            # HMAC-SHA256 signature (compatible with Slack, GitHub, etc.)
            sig = hmac.new(secret.encode(), data, hashlib.sha256).hexdigest()
            headers["X-SecTool-Signature"] = f"sha256={sig}"
            headers["Authorization"] = f"Bearer {secret}"
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            logger.info("Webhook delivered to %s — HTTP %s", url, resp.status)
    except Exception as exc:
        logger.warning("Webhook delivery failed to %s: %s", url, exc)


def _decrypt_secret(s: str | None) -> str | None:
    if not s:
        return None
    try:
        from app.crypto_utils import decrypt
        return decrypt(s)
    except Exception:
        return s  # already plaintext (legacy rows)


def notify_alert(title: str, severity: str, details: str, asset_hostname: str, organization_id: int = 1) -> None:
    """Fire email + webhook notifications for a security alert."""
    for wh in _webhook_configs(organization_id, severity):
        secret = _decrypt_secret(wh.secret)
        if _is_slack_url(wh.url):
            payload = _slack_payload(title, severity, details, asset_hostname)
        else:
            payload = {
                "event": "alert",
                "title": title,
                "severity": severity,
                "asset": asset_hostname,
                "details": details,
                "source": "SecTool",
            }
        send_webhook(wh.url, payload, secret)

    if severity in ("Critical", "High"):
        send_alert_email(
            subject=f"{severity} Alert: {title}",
            body=f"Asset: {asset_hostname}\nSeverity: {severity}\n\n{details}",
        )
