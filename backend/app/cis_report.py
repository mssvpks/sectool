"""HTML and PDF report generation for CIS audits."""
import json
from datetime import datetime
from io import BytesIO

from jinja2 import Template
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.models import CisAudit, CisHost

HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CIS Audit Report — {{ host.name }}</title>
<style>
  * { box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #1a1a1a; background: #fafafa; margin: 0; padding: 32px; line-height: 1.5; }
  .container { max-width: 1100px; margin: 0 auto; background: #fff; padding: 40px; border: 1px solid #e5e5e5; }
  h1 { font-size: 24px; margin: 0 0 4px; }
  .subtitle { color: #666; font-size: 13px; margin-bottom: 24px; }
  .meta { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px 24px; padding: 16px; background: #f5f5f5; margin-bottom: 24px; font-size: 13px; }
  .meta div { display: flex; justify-content: space-between; }
  .meta span:first-child { color: #555; font-weight: 600; }
  .summary { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin: 24px 0; }
  .stat { padding: 16px; text-align: center; border: 1px solid #e5e5e5; }
  .stat .num { font-size: 28px; font-weight: 700; }
  .stat .lbl { font-size: 11px; text-transform: uppercase; color: #666; letter-spacing: 0.05em; margin-top: 4px; }
  .stat.pass .num { color: #16a34a; } .stat.fail .num { color: #dc2626; } .stat.warn .num { color: #d97706; } .stat.score .num { color: #2563eb; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 12px; }
  th, td { padding: 8px 10px; text-align: left; border-bottom: 1px solid #eee; vertical-align: top; }
  th { background: #f5f5f5; font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: #555; }
  .badge { display: inline-block; padding: 2px 8px; font-size: 11px; font-weight: 600; border-radius: 3px; }
  .badge.PASS { background: #dcfce7; color: #15803d; } .badge.FAIL { background: #fee2e2; color: #b91c1c; } .badge.WARN { background: #fef3c7; color: #b45309; }
  h2 { font-size: 16px; margin: 32px 0 8px; padding-bottom: 6px; border-bottom: 2px solid #1a1a1a; }
  .footer { margin-top: 40px; padding-top: 16px; border-top: 1px solid #e5e5e5; font-size: 11px; color: #888; text-align: center; }
</style>
</head>
<body>
  <div class="container">
    <h1>CIS Benchmark Audit Report</h1>
    <div class="subtitle">{{ result.benchmark }} — Generated {{ generated_at }}</div>
    <div class="meta">
      <div><span>Host</span><span>{{ host.name }}</span></div>
      <div><span>Address</span><span>{{ host.hostname }}:{{ host.port }}</span></div>
      <div><span>Hostname (reported)</span><span>{{ result.hostname }}</span></div>
      <div><span>OS</span><span>{{ result.os_release }}</span></div>
      <div><span>Kernel</span><span>{{ result.kernel }}</span></div>
      <div><span>Audit Date (UTC)</span><span>{{ result.audit_date }}</span></div>
      <div><span>Audit ID</span><span>#{{ audit.id }}</span></div>
      <div><span>Triggered By</span><span>{{ audit.triggered_by }}</span></div>
    </div>
    <div class="summary">
      <div class="stat total"><div class="num">{{ result.summary.total }}</div><div class="lbl">Checks</div></div>
      <div class="stat pass"><div class="num">{{ result.summary.passed }}</div><div class="lbl">Passed</div></div>
      <div class="stat fail"><div class="num">{{ result.summary.failed }}</div><div class="lbl">Failed</div></div>
      <div class="stat warn"><div class="num">{{ result.summary.warned }}</div><div class="lbl">Warnings</div></div>
      <div class="stat score"><div class="num">{{ result.summary.score_pct }}%</div><div class="lbl">Score</div></div>
    </div>
    <h2>Failed Checks</h2>
    {% set failed = result.results | selectattr('status','equalto','FAIL') | list %}
    {% if failed %}
    <table>
      <thead><tr><th style="width:90px;">ID</th><th>Title</th><th style="width:60px;">Level</th><th>Detail</th></tr></thead>
      <tbody>{% for r in failed %}<tr><td>{{ r.id }}</td><td>{{ r.title }}</td><td>{{ r.level }}</td><td>{{ r.detail }}</td></tr>{% endfor %}</tbody>
    </table>
    {% else %}<p style="color:#16a34a; font-weight:600;">No failed checks.</p>{% endif %}
    <h2>All Checks</h2>
    <table>
      <thead><tr><th style="width:80px;">Status</th><th style="width:90px;">ID</th><th>Title</th><th style="width:60px;">Level</th><th>Detail</th></tr></thead>
      <tbody>{% for r in result.results %}<tr><td><span class="badge {{ r.status }}">{{ r.status }}</span></td><td>{{ r.id }}</td><td>{{ r.title }}</td><td>{{ r.level }}</td><td>{{ r.detail }}</td></tr>{% endfor %}</tbody>
    </table>
    <div class="footer">Generated by SecTool CIS Auditor — Audit #{{ audit.id }} on {{ generated_at }}</div>
  </div>
</body>
</html>"""


def render_html(audit_id: int, db: Session) -> str:
    audit = db.query(CisAudit).filter(CisAudit.id == audit_id).first()
    if not audit or audit.status != "success":
        raise ValueError("Audit not found or not completed successfully.")
    host = db.query(CisHost).filter(CisHost.id == audit.host_id).first()
    result = json.loads(audit.raw_json) if audit.raw_json else {}
    tmpl = Template(HTML_TEMPLATE)
    return tmpl.render(
        audit=audit, host=host, result=result,
        generated_at=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
    )


def render_pdf(audit_id: int, db: Session) -> bytes:
    audit = db.query(CisAudit).filter(CisAudit.id == audit_id).first()
    if not audit or audit.status != "success":
        raise ValueError("Audit not found or not completed successfully.")
    host = db.query(CisHost).filter(CisHost.id == audit.host_id).first()
    result = json.loads(audit.raw_json) if audit.raw_json else {}

    buf = BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=15 * mm,
        title=f"CIS Audit Report - {host.name}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("Title", parent=styles["Title"], fontSize=18, spaceAfter=6)
    sub_style = ParagraphStyle("Sub", parent=styles["Normal"], fontSize=10, textColor=colors.HexColor("#666666"), spaceAfter=12)
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=12, spaceBefore=14, spaceAfter=6)
    cell = ParagraphStyle("Cell", parent=styles["Normal"], fontSize=8, leading=10)

    flow = []
    flow.append(Paragraph("CIS Benchmark Audit Report", title_style))
    flow.append(Paragraph(
        f"{result.get('benchmark', '')} — Generated {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}", sub_style
    ))

    meta_data = [
        ["Host", host.name, "Audit ID", f"#{audit.id}"],
        ["Address", f"{host.hostname}:{host.port}", "Triggered By", audit.triggered_by],
        ["Reported Hostname", result.get("hostname", ""), "OS", result.get("os_release", "")],
        ["Kernel", result.get("kernel", ""), "Audit Date (UTC)", result.get("audit_date", "")],
    ]
    meta_tbl = Table(meta_data, colWidths=[35 * mm, 55 * mm, 35 * mm, 55 * mm])
    meta_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f5f5f5")),
        ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f5f5f5")),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e5e5e5")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
    ]))
    flow.append(meta_tbl)
    flow.append(Spacer(1, 10))

    s = result.get("summary", {})
    sum_data = [
        ["Total", "Passed", "Failed", "Warnings", "Score"],
        [str(s.get("total", 0)), str(s.get("passed", 0)), str(s.get("failed", 0)), str(s.get("warned", 0)), f"{s.get('score_pct', 0)}%"],
    ]
    sum_tbl = Table(sum_data, colWidths=[36 * mm] * 5)
    sum_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a1a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 16),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("TEXTCOLOR", (1, 1), (1, 1), colors.HexColor("#16a34a")),
        ("TEXTCOLOR", (2, 1), (2, 1), colors.HexColor("#dc2626")),
        ("TEXTCOLOR", (3, 1), (3, 1), colors.HexColor("#d97706")),
        ("TEXTCOLOR", (4, 1), (4, 1), colors.HexColor("#2563eb")),
        ("TOPPADDING", (0, 1), (-1, 1), 10),
        ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e5e5e5")),
    ]))
    flow.append(sum_tbl)

    flow.append(Paragraph("Failed Checks", h2))
    failed = [r for r in result.get("results", []) if r.get("status") == "FAIL"]
    if failed:
        rows = [["ID", "Title", "Level", "Detail"]]
        for r in failed:
            rows.append([
                Paragraph(r.get("id", ""), cell), Paragraph(r.get("title", ""), cell),
                Paragraph(r.get("level", ""), cell), Paragraph(r.get("detail", "")[:200], cell),
            ])
        tbl = Table(rows, colWidths=[22 * mm, 70 * mm, 14 * mm, 74 * mm], repeatRows=1)
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f5f5f5")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 8),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e5e5e5")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ]))
        flow.append(tbl)
    else:
        flow.append(Paragraph("<font color='#16a34a'><b>No failed checks.</b></font>", cell))

    flow.append(PageBreak())
    flow.append(Paragraph("All Checks", h2))
    rows = [["Status", "ID", "Title", "Lvl", "Detail"]]
    for r in result.get("results", []):
        rows.append([
            Paragraph(f"<b>{r.get('status', '')}</b>", cell),
            Paragraph(r.get("id", ""), cell),
            Paragraph(r.get("title", ""), cell),
            Paragraph(r.get("level", ""), cell),
            Paragraph(r.get("detail", "")[:150], cell),
        ])
    tbl = Table(rows, colWidths=[16 * mm, 22 * mm, 64 * mm, 12 * mm, 66 * mm], repeatRows=1)
    style = TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f5f5f5")),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e5e5e5")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ])
    color_map = {"PASS": colors.HexColor("#dcfce7"), "FAIL": colors.HexColor("#fee2e2"), "WARN": colors.HexColor("#fef3c7")}
    for i, r in enumerate(result.get("results", []), start=1):
        c = color_map.get(r.get("status"))
        if c:
            style.add("BACKGROUND", (0, i), (0, i), c)
    tbl.setStyle(style)
    flow.append(tbl)

    doc.build(flow)
    return buf.getvalue()
