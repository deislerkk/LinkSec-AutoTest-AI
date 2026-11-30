# -*- coding: utf-8 -*-
"""
LinkSec·AutoTest AI — 渗透测试报告导出（v3.10.0）
支持 Markdown / HTML / Word(.docx) / PDF 四种格式。
Word 使用 python-docx；PDF 使用 reportlab（纯 Python，无系统依赖）。
"""
import io
import re


def md_to_blocks(md_text):
    """把 Markdown 报告解析为结构化块列表（供 docx/pdf 渲染）。"""
    blocks = []
    for line in md_text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith('# '):
            blocks.append(('h1', s[2:].strip()))
        elif s.startswith('## '):
            blocks.append(('h2', s[3:].strip()))
        elif s.startswith('### '):
            blocks.append(('h3', s[4:].strip()))
        elif s.startswith('---'):
            blocks.append(('hr', ''))
        elif re.match(r'^\d+\.\s', s) or re.match(r'^[-*]\s', s):
            text = re.sub(r'^(\d+\.|[-*])\s*', '', s)
            blocks.append(('bullet', _strip_md(text)))
        elif s.startswith('**') and s.endswith('**'):
            blocks.append(('strong', _strip_md(s[2:-2])))
        else:
            blocks.append(('p', _strip_md(s)))
    return blocks


def _strip_md(s):
    s = re.sub(r'\*\*([^*]+)\*\*', r'\1', s)
    s = re.sub(r'`([^`]+)`', r'\1', s)
    s = re.sub(r'🔴|🟠|🟡|✅|▶', '', s).strip()
    return s


# ─── Word 导出 ──────────────────────────────────────────────────────────────
def to_docx(report_md, title='渗透测试报告'):
    from docx import Document
    from docx.shared import Pt
    from docx.enum.text import WD_ALIGN_PARAGRAPH

    doc = Document()
    style = doc.styles['Normal']
    style.font.name = 'Calibri'
    style.font.size = Pt(11)

    h = doc.add_heading(title, 0)
    h.alignment = WD_ALIGN_PARAGRAPH.CENTER

    for kind, text in md_to_blocks(report_md):
        if kind == 'h1':
            doc.add_heading(text, level=1)
        elif kind == 'h2':
            doc.add_heading(text, level=2)
        elif kind == 'h3':
            doc.add_heading(text, level=3)
        elif kind == 'hr':
            pass
        elif kind == 'bullet':
            p = doc.add_paragraph(text, style='List Bullet')
        elif kind == 'strong':
            p = doc.add_paragraph()
            run = p.add_run(text)
            run.bold = True
        else:
            doc.add_paragraph(text)

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


# ─── PDF 导出 ────────────────────────────────────────────────────────────────
def to_pdf(report_md, title='渗透测试报告'):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
    from reportlab.lib.colors import HexColor

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=20 * mm, bottomMargin=20 * mm)
    styles = getSampleStyleSheet()
    styles['Title'].fontName = 'Helvetica-Bold'
    styles['Title'].textColor = HexColor('#0f1e3d')
    body = ParagraphStyle('Body', parent=styles['BodyText'], fontName='Helvetica',
                          fontSize=10.5, leading=15, spaceAfter=4)
    bullet = ParagraphStyle('Bullet', parent=body, leftIndent=10 * mm,
                            bulletIndent=2 * mm, spaceAfter=2)

    story = [Paragraph(title, styles['Title']), Spacer(1, 6 * mm)]
    for kind, text in md_to_blocks(report_md):
        if kind == 'h1':
            story.append(Paragraph(text, styles['Heading1']))
        elif kind == 'h2':
            story.append(Paragraph(text, styles['Heading2']))
        elif kind == 'h3':
            story.append(Paragraph(text, styles['Heading3']))
        elif kind == 'hr':
            story.append(Spacer(1, 3 * mm))
        elif kind == 'bullet':
            story.append(Paragraph(f'• {text}', bullet))
        elif kind == 'strong':
            story.append(Paragraph(f'<b>{text}</b>', body))
        else:
            story.append(Paragraph(text, body))

    doc.build(story)
    return buf.getvalue()
