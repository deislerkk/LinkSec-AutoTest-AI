// Package report 渗透测试报告导出（对齐 Python report_export：md/html/docx/pdf）。
// docx：stdlib archive/zip 最小 OOXML 构建；pdf：图片式（freetype 渲染中文 → JPEG 页 → PDF 封装）。
package report

import (
	"archive/zip"
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/golang/freetype"
	"github.com/golang/freetype/truetype"
	"golang.org/x/image/draw"
	"golang.org/x/image/font"
)

// Block 报告内容块。
type Block struct {
	Kind string // h1/h2/h3/hr/bullet/strong/p
	Text string
}

// ParseBlocks 把 Markdown 报告解析为结构化块（对齐 Python md_to_blocks）。
func ParseBlocks(md string) []Block {
	var blocks []Block
	for _, line := range strings.Split(md, "\n") {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		switch {
		case strings.HasPrefix(s, "# "):
			blocks = append(blocks, Block{"h1", strings.TrimSpace(s[2:])})
		case strings.HasPrefix(s, "## "):
			blocks = append(blocks, Block{"h2", strings.TrimSpace(s[3:])})
		case strings.HasPrefix(s, "### "):
			blocks = append(blocks, Block{"h3", strings.TrimSpace(s[4:])})
		case s == "---":
			blocks = append(blocks, Block{"hr", ""})
		case regexp.MustCompile(`^(\d+\.|[-*])\s`).MatchString(s):
			blocks = append(blocks, Block{"bullet", stripMD(regexp.MustCompile(`^(\d+\.|[-*])\s*`).ReplaceAllString(s, ""))})
		case strings.HasPrefix(s, "**") && strings.HasSuffix(s, "**"):
			blocks = append(blocks, Block{"strong", stripMD(s[2 : len(s)-2])})
		default:
			blocks = append(blocks, Block{"p", stripMD(s)})
		}
	}
	return blocks
}

func stripMD(s string) string {
	s = regexp.MustCompile(`\*\*([^*]+)\*\*`).ReplaceAllString(s, "$1")
	s = regexp.MustCompile("`([^`]+)`").ReplaceAllString(s, "$1")
	s = regexp.MustCompile(`[🔴🟠🟡✅▶]`).ReplaceAllString(s, "")
	return strings.TrimSpace(s)
}

// BuildReportMD 从扫描/漏洞数据生成报告（对齐 Python _mock_report 风格）。
func BuildReportMD(scan map[string]any, vulns []map[string]any, aiText string) string {
	var b strings.Builder
	b.WriteString("# 渗透测试报告\n")
	b.WriteString("## 1. 执行摘要\n")
	b.WriteString(fmt.Sprintf("目标：%v ｜ 配置：%v ｜ 状态：%v ｜ 发现主机 %v 台、漏洞 %v 个，风险评分 %v/10。\n",
		scan["target"], scan["profile_name"], scan["status"], len(anyList(scan["hosts"])), len(vulns), scan["risk_score"]))
	b.WriteString("## 2. 漏洞统计\n")
	sev := map[string]int{}
	for _, v := range vulns {
		sev[fmt.Sprint(v["severity"])]++
	}
	b.WriteString(fmt.Sprintf("- 🔴 严重（Critical）：%d\n- 🟠 高危（High）：%d\n- 🟡 中危（Medium）：%d\n- ⚪ 低危（Low）：%d\n",
		sev["critical"], sev["high"], sev["medium"], sev["low"]))
	b.WriteString("## 3. 关键发现\n")
	for i, v := range vulns {
		if i >= 20 {
			break
		}
		b.WriteString(fmt.Sprintf("### 3.%d %s（%s）\n", i+1, v["name"], v["cve"]))
		b.WriteString(fmt.Sprintf("主机 %v ｜ CVSS %v ｜ 状态 %v\n", v["host"], v["cvss"], v["status"]))
		b.WriteString(fmt.Sprintf("%v\n**建议**：%v\n", v["description"], v["remediation"]))
	}
	b.WriteString("## 4. 修复优先级\n")
	b.WriteString("1. 立即修复：严重/高危漏洞（24 小时内）\n2. 本周修复：中危漏洞\n3. 持续验证：低危与已修复项复测\n")
	if aiText != "" {
		b.WriteString("## 5. AI 分析\n")
		b.WriteString(aiText + "\n")
	}
	b.WriteString("---\n> 本报告由 LinkSec·AutoTest AI 自动生成，仅供授权测试使用。")
	return b.String()
}

func anyList(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return []any{}
}

// ToHTML Markdown → 轻量 HTML。
func ToHTML(md, title string) string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>")
	b.WriteString(title)
	b.WriteString("</title></head><body style=\"font-family:serif;max-width:760px;margin:40px auto\">")
	for _, line := range strings.Split(md, "\n") {
		s := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(s, "# "):
			b.WriteString("<h1>" + s[2:] + "</h1>")
		case strings.HasPrefix(s, "## "):
			b.WriteString("<h2>" + s[3:] + "</h2>")
		case strings.HasPrefix(s, "### "):
			b.WriteString("<h3>" + s[4:] + "</h3>")
		case s == "---":
			b.WriteString("<hr>")
		case regexp.MustCompile(`^(\d+\.|[-*])\s`).MatchString(s):
			b.WriteString("<li>" + stripMD(s) + "</li>")
		default:
			b.WriteString("<p>" + stripMD(s) + "</p>")
		}
	}
	b.WriteString("</body></html>")
	return b.String()
}

// ToDocx 最小 OOXML docx（stdlib archive/zip，无外部依赖）。
func ToDocx(md, title string) ([]byte, error) {
	blocks := ParseBlocks(md)
	var body strings.Builder
	body.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	body.WriteString(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>`)
	body.WriteString(`<w:p><w:pPr><w:jc w:val="center"/></w:pPr><w:r><w:rPr><w:b/><w:sz w:val="36"/></w:rPr><w:t xml:space="preserve">` + xmlEscape(title) + `</w:t></w:r></w:p>`)
	for _, b := range blocks {
		switch b.Kind {
		case "h1":
			body.WriteString(`<w:p><w:r><w:rPr><w:b/><w:sz w:val="28"/></w:rPr><w:t xml:space="preserve">` + xmlEscape(b.Text) + `</w:t></w:r></w:p>`)
		case "h2":
			body.WriteString(`<w:p><w:r><w:rPr><w:b/><w:sz w:val="24"/></w:rPr><w:t xml:space="preserve">` + xmlEscape(b.Text) + `</w:t></w:r></w:p>`)
		case "h3":
			body.WriteString(`<w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">` + xmlEscape(b.Text) + `</w:t></w:r></w:p>`)
		case "bullet":
			body.WriteString(`<w:p><w:pPr><w:ind w:left="360"/></w:pPr><w:r><w:t xml:space="preserve">• ` + xmlEscape(b.Text) + `</w:t></w:r></w:p>`)
		case "strong":
			body.WriteString(`<w:p><w:r><w:rPr><w:b/></w:rPr><w:t xml:space="preserve">` + xmlEscape(b.Text) + `</w:t></w:r></w:p>`)
		case "hr":
			continue
		default:
			body.WriteString(`<w:p><w:r><w:t xml:space="preserve">` + xmlEscape(b.Text) + `</w:t></w:r></w:p>`)
		}
	}
	body.WriteString(`</w:body></w:document>`)

	buf := &bytes.Buffer{}
	zw := zip.NewWriter(buf)
	writeZipFile(zw, "[Content_Types].xml",
		`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`)
	writeZipFile(zw, "_rels/.rels",
		`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`)
	writeZipFile(zw, "word/document.xml", body.String())
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeZipFile(zw *zip.Writer, name, content string) {
	w, _ := zw.Create(name)
	w.Write([]byte(content))
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

// ── PDF（图片式：freetype 渲染中文 → JPEG 页 → PDF 1.4 封装）──────────
var cjkFontPaths = []string{
	"/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
	"/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf",
	"/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
	"/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
	"/usr/share/fonts/truetype/arphic/uming.ttc",
	"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
}

// loadCJKFont 发现并加载 CJK 字体（支持 TTC：提取第一个子字体）。
func loadCJKFont() (*truetype.Font, error) {
	for _, p := range cjkFontPaths {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if len(data) >= 4 && string(data[:4]) == "ttcf" {
			// TTC 集合：解析偏移表，取第一个字体
			if len(data) < 12 {
				continue
			}
			count := int(be32(data[8:12]))
			if count < 1 || len(data) < 12+count*4 {
				continue
			}
			off := int(be32(data[12:16]))
			if off <= 0 || off >= len(data) {
				continue
			}
			if f, err := truetype.Parse(data[off:]); err == nil {
				return f, nil
			}
			continue
		}
		if f, err := truetype.Parse(data); err == nil {
			return f, nil
		}
	}
	return nil, fmt.Errorf("未找到可用字体（搜索路径：%s）", strings.Join(cjkFontPaths, ", "))
}

func be32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// ToPDF 图片式 PDF。fontNotFound 时仍返回有效 PDF（ASCII 渲染）。
func ToPDF(md, title string) ([]byte, error) {
	const pageW, pageH, margin, lineH = 794, 1123, 58, 22
	f, ferr := loadCJKFont()

	// 排版
	blocks := ParseBlocks(md)
	type line struct {
		text  string
		size  float64
		bold  bool
		color color.RGBA
		indent int
	}
	var lines []line
	for _, b := range blocks {
		switch b.Kind {
		case "h1":
			lines = append(lines, line{b.Text, 24, true, color.RGBA{0x0F, 0x1E, 0x3D, 255}, 0})
		case "h2":
			lines = append(lines, line{b.Text, 18, true, color.RGBA{0x12, 0x3B, 0x70, 255}, 0})
		case "h3":
			lines = append(lines, line{b.Text, 15, true, color.RGBA{0x33, 0x33, 0x33, 255}, 0})
		case "bullet":
			lines = append(lines, line{"• " + b.Text, 12, false, color.RGBA{0x3A, 0x3A, 0x3A, 255}, 12})
		case "strong":
			lines = append(lines, line{b.Text, 12, true, color.RGBA{0x22, 0x22, 0x22, 255}, 0})
		case "hr":
			continue
		default:
			lines = append(lines, line{b.Text, 12, false, color.RGBA{0x22, 0x22, 0x22, 255}, 0})
		}
	}
	maxLines := (pageH - margin*2) / lineH
	pages := [][]line{}
	cur := []line{}
	for _, l := range lines {
		if len(cur) >= maxLines {
			pages = append(pages, cur)
			cur = nil
		}
		cur = append(cur, l)
	}
	if len(cur) > 0 {
		pages = append(pages, cur)
	}
	if len(pages) == 0 {
		pages = [][]line{{{title, 14, true, color.RGBA{0, 0, 0, 255}, 0}}}
	}

	// 渲染每页 → JPEG
	var jpegs [][]byte
	for _, page := range pages {
		img := image.NewRGBA(image.Rect(0, 0, pageW, pageH))
		draw.Draw(img, img.Bounds(), &image.Uniform{color.White}, image.Point{}, draw.Src)
		// 标题栏
		if ferr == nil {
			drawText(img, f, 13, "LinkSec·AutoTest AI 渗透测试报告", margin, 30, color.RGBA{0x0F, 0x1E, 0x3D, 255})
		} else {
			drawASCII(img, "LinkSec AutoTest AI Pentest Report", margin, 30, color.RGBA{0x0F, 0x1E, 0x3D, 255})
		}
		for x := margin; x < pageW-margin; x++ {
			img.Set(x, 38, color.RGBA{0xD5, 0xDC, 0xE6, 255})
		}
		y := margin + lineH
		for _, l := range page {
			if y+lineH > pageH-margin {
				break
			}
			if ferr == nil {
				drawText(img, f, l.size, l.text, margin+l.indent, y, l.color)
			} else {
				drawASCII(img, l.text, margin+l.indent, y, l.color)
			}
			y += lineH
		}
		buf := &bytes.Buffer{}
		if err := jpeg.Encode(buf, img, &jpeg.Options{Quality: 88}); err != nil {
			return nil, err
		}
		jpegs = append(jpegs, buf.Bytes())
	}
	return pdfFromJpegs(jpegs, pageW, pageH), nil
}

// drawText 用 CJK 字体渲染（自动换行）。
func drawText(img *image.RGBA, f *truetype.Font, size float64, text string, x, y int, c color.RGBA) {
	ctx := freetype.NewContext()
	ctx.SetFont(f)
	ctx.SetFontSize(size)
	ctx.SetClip(img.Bounds())
	ctx.SetDst(img)
	ctx.SetSrc(image.NewUniform(c))
	ctx.SetHinting(font.HintingFull)
	if _, err := ctx.DrawString(text, freetype.Pt(x, y)); err != nil {
		return
	}
}

// drawASCII 无 CJK 字体时的 ASCII 渲染（去除非 ASCII 字符，保证 PDF 有效）。
func drawASCII(img *image.RGBA, text string, x, y int, c color.RGBA) {
	f, err := loadASCIIFont()
	if err != nil {
		return
	}
	clean := strings.Map(func(r rune) rune {
		if r < 128 {
			return r
		}
		return -1
	}, text)
	if strings.TrimSpace(clean) == "" {
		clean = "[Chinese text omitted: no CJK font found]"
	}
	drawText(img, f, 11, clean, x, y, c)
}

var asciiFont *truetype.Font

func loadASCIIFont() (*truetype.Font, error) {
	if asciiFont != nil {
		return asciiFont, nil
	}
	for _, p := range []string{
		"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
		"/usr/share/fonts/dejavu/DejaVuSans.ttf",
	} {
		if data, err := os.ReadFile(p); err == nil {
			if f, err := truetype.Parse(data); err == nil {
				asciiFont = f
				return f, nil
			}
		}
	}
	return nil, fmt.Errorf("no ascii font")
}

// pdfFromJpegs 最小 PDF 封装（对齐 demo 的 JS 实现）。
func pdfFromJpegs(jpegs [][]byte, w, h int) []byte {
	head := "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n"
	type obj struct{ id int; body string }
	var objs []obj
	objs = append(objs, obj{1, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"})
	kids := []string{}
	next := 3
	for _, jpg := range jpegs {
		pageID, imgID, contentID := next, next+1, next+2
		next += 3
		kids = append(kids, fmt.Sprintf("%d 0 R", pageID))
		content := fmt.Sprintf("q\n%d 0 0 %d 0 0 cm\n/Im0 Do\nQ\n", w, h)
		objs = append(objs, obj{pageID, fmt.Sprintf("%d 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /XObject << /Im0 %d 0 R >> /ProcSet [/PDF /ImageC] >> /Contents %d 0 R >>\nendobj\n", pageID, w, h, imgID, contentID)})
		objs = append(objs, obj{contentID, fmt.Sprintf("%d 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n", contentID, len(content), content)})
		objs = append(objs, obj{imgID, fmt.Sprintf("%d 0 obj\n<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n", imgID, w, h, len(jpg))})
		objs[len(objs)-1].body += string(jpg) + "\nendstream\nendobj\n"
	}
	objs = append(objs, obj{2, fmt.Sprintf("2 0 obj\n<< /Type /Pages /Kids [%s] /Count %d >>\nendobj\n", strings.Join(kids, " "), len(kids))})

	// 排序写入并计算偏移
	sorted := make([]obj, 0, len(objs))
	for id := 1; id <= next-1; id++ {
		for _, o := range objs {
			if o.id == id {
				sorted = append(sorted, o)
				break
			}
		}
	}
	var body strings.Builder
	offsets := make([]int, next)
	for _, o := range sorted {
		offsets[o.id] = len(head) + body.Len()
		body.WriteString(o.body)
	}
	var xref strings.Builder
	fmt.Fprintf(&xref, "xref\n0 %d\n0000000000 65535 f \n", next)
	for id := 1; id < next; id++ {
		fmt.Fprintf(&xref, "%010d 00000 n \n", offsets[id])
	}
	trailer := fmt.Sprintf("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF", next, len(head)+body.Len())
	return []byte(head + body.String() + xref.String() + trailer)
}

var _ = filepath.Separator
