"""PDF report generation using ReportLab."""
import io
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

W, H = A4
STYLES = getSampleStyleSheet()

_HDR = TableStyle([
    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a5f")),
    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
    ("FONTSIZE", (0, 0), (-1, 0), 9),
    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f0f4f8")]),
    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cccccc")),
    ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
    ("FONTSIZE", (0, 1), (-1, -1), 8),
    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ("TOPPADDING", (0, 0), (-1, -1), 4),
    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
])

SEV_COLOR = {
    "Critical": colors.HexColor("#dc2626"),
    "High":     colors.HexColor("#ea580c"),
    "Medium":   colors.HexColor("#d97706"),
    "Low":      colors.HexColor("#16a34a"),
}


def _title_style(size=16):
    return ParagraphStyle("title", parent=STYLES["Normal"], fontSize=size,
                          textColor=colors.HexColor("#1e3a5f"), spaceAfter=6, fontName="Helvetica-Bold")


def _subtitle():
    return ParagraphStyle("sub", parent=STYLES["Normal"], fontSize=9,
                          textColor=colors.HexColor("#6b7280"), spaceAfter=12)


def _sev_cell(sev: str) -> Paragraph:
    c = SEV_COLOR.get(sev, colors.grey)
    return Paragraph(
        f'<font color="{c.hexval()}">{sev}</font>',
        ParagraphStyle("sev", parent=STYLES["Normal"], fontSize=8)
    )


def generate_findings_pdf(findings: list[dict], org_name: str = "SecTool") -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=2*cm, bottomMargin=2*cm,
                            leftMargin=2*cm, rightMargin=2*cm)
    story = []
    story.append(Paragraph("Vulnerability Findings Report", _title_style(18)))
    story.append(Paragraph(f"{org_name}  ·  Generated {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
                           _subtitle()))
    story.append(HRFlowable(width="100%", color=colors.HexColor("#1e3a5f"), thickness=1))
    story.append(Spacer(1, 0.4*cm))

    headers = ["CVE", "Package", "Severity", "CVSS", "Asset", "Status", "Due Date"]
    rows = [headers]
    for f in findings:
        rows.append([
            f.get("cve", ""),
            f.get("package_name", "")[:30],
            _sev_cell(f.get("severity", "")),
            str(f.get("cvss", "")),
            (f.get("asset_hostname") or "")[:25],
            f.get("status", ""),
            str(f.get("due_date", "")[:10] if f.get("due_date") else ""),
        ])

    col_widths = [3.5*cm, 4*cm, 2*cm, 1.5*cm, 3.5*cm, 2.5*cm, 2.5*cm]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    t.setStyle(_HDR)
    story.append(t)
    doc.build(story)
    return buf.getvalue()


def generate_grc_audit_pdf(audit: dict, findings: list[dict], org_name: str = "SecTool") -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=2*cm, bottomMargin=2*cm,
                            leftMargin=2*cm, rightMargin=2*cm)
    story = []
    story.append(Paragraph("GRC Audit Report", _title_style(18)))
    story.append(Paragraph(f"{org_name}  ·  Generated {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
                           _subtitle()))
    story.append(HRFlowable(width="100%", color=colors.HexColor("#1e3a5f"), thickness=1))
    story.append(Spacer(1, 0.4*cm))

    meta_rows = [
        ["Audit Name", audit.get("name", "")],
        ["Type", audit.get("audit_type", "")],
        ["Status", audit.get("status", "")],
        ["Lead Auditor", audit.get("lead_auditor", "")],
        ["Scope", (audit.get("scope") or "")[:80]],
        ["Conclusion", (audit.get("conclusion") or "")[:80]],
    ]
    t = Table(meta_rows, colWidths=[4*cm, 13*cm])
    t.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor("#f0f4f8")]),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cccccc")),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(t)
    story.append(Spacer(1, 0.6*cm))
    story.append(Paragraph("Audit Findings", _title_style(13)))
    story.append(Spacer(1, 0.2*cm))

    if findings:
        headers = ["Control", "Title", "Severity", "Recommendation", "Status"]
        rows = [headers]
        for f in findings:
            rows.append([
                f.get("control_ref", ""),
                (f.get("title") or "")[:40],
                _sev_cell(f.get("severity", "")),
                (f.get("recommendation") or "")[:50],
                f.get("status", ""),
            ])
        col_widths = [2.5*cm, 5*cm, 2*cm, 6.5*cm, 2.5*cm]
        t2 = Table(rows, colWidths=col_widths, repeatRows=1)
        t2.setStyle(_HDR)
        story.append(t2)
    else:
        story.append(Paragraph("No findings recorded.", STYLES["Normal"]))

    doc.build(story)
    return buf.getvalue()


def generate_compliance_pdf(framework: dict, controls: list[dict], stats: dict,
                            org_name: str = "SecTool") -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=2*cm, bottomMargin=2*cm,
                            leftMargin=2*cm, rightMargin=2*cm)
    story = []
    story.append(Paragraph(f"{framework.get('name', '')} Compliance Report", _title_style(18)))
    story.append(Paragraph(f"{org_name}  ·  Generated {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}",
                           _subtitle()))
    story.append(HRFlowable(width="100%", color=colors.HexColor("#1e3a5f"), thickness=1))
    story.append(Spacer(1, 0.4*cm))
    pct = stats.get("compliance_percent", 0)
    story.append(Paragraph(f"Overall Compliance: <b>{pct:.1f}%</b>  |  "
                           f"Implemented: {stats.get('implemented', 0)}  |  "
                           f"Partial: {stats.get('partial', 0)}  |  "
                           f"Not Implemented: {stats.get('not_implemented', 0)}",
                           STYLES["Normal"]))
    story.append(Spacer(1, 0.4*cm))

    headers = ["Ref", "Domain", "Title", "Status", "Last Tested", "Test Result"]
    rows = [headers]
    for c in controls:
        rows.append([
            c.get("control_ref", ""),
            (c.get("domain") or "")[:20],
            (c.get("title") or "")[:40],
            c.get("status", ""),
            str(c.get("last_tested", "") or "")[:10],
            c.get("test_result", "") or "",
        ])
    col_widths = [2*cm, 3*cm, 6*cm, 3*cm, 2.5*cm, 2*cm]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    t.setStyle(_HDR)
    story.append(t)
    doc.build(story)
    return buf.getvalue()
