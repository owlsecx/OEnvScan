package main

import (
	"fmt"
	"html"
	"path/filepath"
	"strconv"
	"strings"
)

// ====================================================================
//  HTML REPORT
// ====================================================================

func exportHTML(r Report) string {
	e := html.EscapeString
	tiles := [][3]string{{"Grade", r.Grade, fmt.Sprintf("%d/100", r.Score)}}
	if r.Unknown {
		tiles[0][2] = "nothing to grade"
	}
	for _, sv := range sevOrder[:4] {
		tiles = append(tiles, [3]string{strings.ToUpper(sv[:1]) + strings.ToLower(sv[1:]), strconv.Itoa(r.Counts[sv]), "findings"})
	}
	tiles = append(tiles, [3]string{"Scanned", strconv.Itoa(r.Files), "files"})
	rows := func(fs []Finding) [][]string {
		out := [][]string{}
		for _, f := range fs {
			out = append(out, []string{htmlChip(f.Severity, strings.ToLower(f.Severity)), e(f.Title), e(location(f)), e(f.Key),
				e(f.Evidence), e(f.Detail), e(f.Fix)})
		}
		return out
	}
	head := []string{"Severity", "Finding", "Where", "Key", "Value (masked)", "Detail", "What to do"}
	if showSecrets {
		head[4] = "Value"
	}
	body := htmlTiles(tiles)
	if len(r.Findings) > 0 {
		body += "<h2>Findings</h2>" + htmlSearch("Filter by file, key, rule…") + htmlTable(head, rows(r.Findings), true)
	} else if !r.Unknown {
		body += "<h2>No secrets or misconfigurations detected</h2>"
	}
	if len(r.Accepted) > 0 {
		body += "<h2>Accepted by an ignore rule or baseline, not counted</h2>" + htmlTable(head, rows(r.Accepted), false)
	}
	if len(r.Resolved) > 0 {
		list := [][]string{}
		for _, x := range r.Resolved {
			list = append(list, []string{e(x)})
		}
		body += "<h2>In the baseline and gone now</h2>" + htmlTable([]string{"Finding"}, list, false)
	}
	return htmlPage(APPNAME, VERSION, AUTHOR+" · "+WEBSITE, "secret and setting scan",
		[][2]string{{"Target", r.Target}, {"Generated", r.Generated}}, body, r.note())
}

// note says what the reader must know beside the findings.
func (r Report) note() string {
	var out []string
	if r.Unknown {
		out = append(out, "nothing was recognised as settings or secrets, so there is no grade")
	}
	if r.Hidden > 0 {
		out = append(out, fmt.Sprintf("%d finding(s) below the chosen severity are hidden, the grade counts them", r.Hidden))
	}
	return strings.Join(out, "; ")
}

// formatFor: --format, else the ending of the output file, else text.
func formatFor(format, output string) string {
	if format != "" {
		return format
	}
	switch ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(output), ".")); ext {
	case "md", "json", "csv", "sarif", "html", "htm":
		return ext
	}
	return "txt"
}

// inputEnded is set when the keyboard or pipe is closed.
var inputEnded bool

func readLine() string {
	s, err := stdin.ReadString('\n')
	inputEnded = err != nil
	return strings.TrimSpace(s)
}
