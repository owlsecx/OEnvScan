package main

import (
	"fmt"
	"html"
	"strings"
)

// ============================================================
//  HTML report parts
// ============================================================

// severityHex gives every severity the same colour in all charts and chips.
var severityHex = map[string]string{"critical": "#a01c1c", "high": "#d03b3b", "medium": "#d9822b",
	"low": "#c9a227", "info": "#8a8984", "good": "#2e9e4f"}

const htmlStyle = `:root{--bg:#f4f4f2;--surface:#fcfcfb;--ink:#0b0b0b;--ink2:#52514e;--muted:#6f6e69;--line:#e2e1dc;--brand:#0e7c86;--chip:#efeeea}
@media (prefers-color-scheme:dark){:root{--bg:#111110;--surface:#1a1a19;--ink:#f0efec;--ink2:#c3c2b7;--muted:#98978f;--line:#2e2e2b;--brand:#3fc1cc;--chip:#262624}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:24px 16px 48px}h1{margin:0;font-size:22px}h1 span{color:var(--brand)}
h2{font-size:16px;margin:26px 0 10px}.meta{color:var(--ink2);font-size:13px;margin:6px 0 20px}.meta b{color:var(--ink)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.tile,.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.tile .k{color:var(--ink2);font-size:12px}.tile .v{font-size:26px;font-weight:650;font-variant-numeric:tabular-nums}.tile .s{color:var(--muted);font-size:12px}
.bar{display:grid;grid-template-columns:110px 1fr 48px;align-items:center;gap:10px;margin:6px 0;font-size:13px}
.bar i{display:block;height:12px;border-radius:0 4px 4px 0;background:var(--brand);min-width:2px}.bar b{text-align:right;font-weight:400;font-variant-numeric:tabular-nums}
.tools{display:flex;gap:8px;margin-bottom:10px}.tools input{flex:1;background:var(--surface);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit}
.wrap{overflow-x:auto;background:var(--surface);border:1px solid var(--line);border-radius:10px}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--ink2);font-weight:600;white-space:nowrap}table.sort th{cursor:pointer;user-select:none}tr:last-child td{border-bottom:0}
td.n{white-space:nowrap;font-variant-numeric:tabular-nums}td.b{font-family:ui-monospace,Consolas,monospace;font-size:12px;overflow-wrap:anywhere;min-width:220px}
.chip{display:inline-flex;align-items:center;gap:6px;background:var(--chip);border-radius:12px;padding:2px 9px;font-size:12px;margin:0 4px 4px 0}
.chip::before{content:"";width:8px;height:8px;border-radius:50%;background:var(--c);flex:none}
.path{margin:8px 0;line-height:2}.path b{background:var(--chip);border-radius:8px;padding:3px 8px;font-weight:500}.path i{font-style:normal;color:var(--muted);font-size:12px;margin:0 4px}
details{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:10px 16px;margin:8px 0}summary{cursor:pointer;font-weight:600}details p{margin:8px 0}
footer{color:var(--muted);font-size:12px;margin-top:26px}
@media print{.tools{display:none}body{background:#fff}}`

const htmlScript = `document.querySelectorAll('table.sort').forEach(function(t){var b=t.tBodies[0];
t.querySelectorAll('th').forEach(function(h,i){var up=false;h.addEventListener('click',function(){up=!up;
Array.from(b.rows).sort(function(x,y){var c=x.cells[i].textContent.localeCompare(y.cells[i].textContent,undefined,{numeric:true});return up?c:-c})
.forEach(function(r){b.appendChild(r)})})})});
var q=document.getElementById('q');if(q)q.addEventListener('input',function(){var s=q.value.toLowerCase();
document.querySelectorAll('table.find tbody tr, details.find').forEach(function(r){r.style.display=r.textContent.toLowerCase().indexOf(s)<0?'none':''})});`

// htmlPage builds one self-contained page: no external files, light and dark.
// meta holds label/value pairs; body is ready HTML.
func htmlPage(tool, version, credit, title string, meta [][2]string, body, note string) string {
	e := html.EscapeString
	var info []string
	for _, m := range meta {
		info = append(info, e(m[0])+": <b>"+e(m[1])+"</b>")
	}
	if note != "" {
		note = " — " + e(note)
	}
	return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>` +
		e(tool) + " — " + e(title) + "</title><style>" + htmlStyle + "</style></head><body><main>\n<h1><span>" + e(tool) + "</span> — " +
		e(title) + `</h1><div class="meta">` + strings.Join(info, "<br>") + "</div>\n" + body + "\n<footer>" +
		e(tool) + " " + e(version) + " · " + e(credit) + note + "</footer>\n</main><script>" + htmlScript + "</script></body></html>\n"
}

// htmlTiles shows label, value and a short note per tile.
func htmlTiles(tiles [][3]string) string {
	e := html.EscapeString
	var b strings.Builder
	b.WriteString(`<section class="tiles">`)
	for _, t := range tiles {
		b.WriteString(`<div class="tile"><div class="k">` + e(t[0]) + `</div><div class="v">` + e(t[1]) + `</div><div class="s">` + e(t[2]) + "</div></div>")
	}
	b.WriteString("</section>\n")
	return b.String()
}

func htmlChip(text, severity string) string {
	return `<span class="chip" style="--c:` + severityHex[strings.ToLower(severity)] + `">` + html.EscapeString(text) + "</span>"
}

// htmlTable writes a sortable table; cells are ready HTML.
func htmlTable(headers []string, rows [][]string, find bool) string {
	cls := "sort"
	if find {
		cls += " find"
	}
	var b strings.Builder
	b.WriteString(`<div class="wrap"><table class="` + cls + `"><thead><tr>`)
	for _, h := range headers {
		b.WriteString("<th>" + html.EscapeString(h) + "</th>")
	}
	b.WriteString("</tr></thead><tbody>")
	for _, r := range rows {
		b.WriteString("<tr>")
		for _, c := range r {
			b.WriteString("<td>" + c + "</td>")
		}
		b.WriteString("</tr>\n")
	}
	b.WriteString("</tbody></table></div>\n")
	return b.String()
}

func htmlSearch(placeholder string) string {
	return `<div class="tools"><input id="q" type="search" placeholder="` + html.EscapeString(placeholder) + `" aria-label="Filter"></div>` + "\n"
}

type htmlBar struct {
	label string
	n     int
}

// htmlBars draws one bar per entry; the longest one fills the width.
func htmlBars(title string, bars []htmlBar) string {
	top := 1
	for _, b := range bars {
		top = max(top, b.n)
	}
	var s strings.Builder
	s.WriteString("<h2>" + html.EscapeString(title) + `</h2><div class="card">`)
	for _, b := range bars {
		fmt.Fprintf(&s, `<div class="bar"><span>%s</span><span><i style="width:%.1f%%"></i></span><b>%d</b></div>`,
			html.EscapeString(b.label), float64(b.n)*100/float64(top), b.n)
	}
	s.WriteString("</div>\n")
	return s.String()
}
