package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ====================================================================
//  DOMAIN MODEL
// ====================================================================

const (
	SevCritical = "CRITICAL"
	SevHigh     = "HIGH"
	SevMedium   = "MEDIUM"
	SevLow      = "LOW"
	SevInfo     = "INFO"
)

var sevRank = map[string]int{SevCritical: 5, SevHigh: 4, SevMedium: 3, SevLow: 2, SevInfo: 1}

var sevOrder = []string{SevCritical, SevHigh, SevMedium, SevLow, SevInfo}

func sevColor(s string) string {
	switch s {
	case SevCritical:
		return col(s, R+B)
	case SevHigh:
		return col(s, R)
	case SevMedium:
		return col(s, OR)
	case SevLow:
		return col(s, YLW)
	default:
		return col(s, CY)
	}
}

func maxSev(a, b string) string {
	if sevRank[b] > sevRank[a] {
		return b
	}
	return a
}

// Finding is one issue at one location. Evidence is always masked unless
// --show-secrets is given; the raw value never leaves the process.
type Finding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	Key      string `json:"key,omitempty"`
	Evidence string `json:"evidence,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Fix      string `json:"fix,omitempty"`
	// Fingerprint is stable across runs (no line number, no raw value):
	// rule + path + key + hash of the value. Baselines and ignore files use it.
	Fingerprint string `json:"fingerprint,omitempty"`
	secret      bool   // finding is about a credential value (drives git/perm context)
	vfp         string // hash of the raw secret value ("" when not a value finding)
}

type Report struct {
	Tool       string         `json:"tool"`
	Version    string         `json:"version"`
	Target     string         `json:"target"`
	Generated  string         `json:"generated"`
	Files      int            `json:"files_scanned"`
	Suppressed int            `json:"suppressed,omitempty"`
	Counts     map[string]int `json:"counts"`
	Score      int            `json:"score"`
	Grade      string         `json:"grade"`
	Findings   []Finding      `json:"findings"`
	Accepted   []Finding      `json:"accepted,omitempty"`
	Resolved   []string       `json:"resolved,omitempty"` // in the baseline, no longer found
	Hidden     int            `json:"hidden,omitempty"`
	Unknown    bool           `json:"not_recognised,omitempty"` // nothing to grade
}

// newFinding fills title/severity/fix from the catalog.
func newFinding(id, file string, line int, key, evidence, detail string) Finding {
	r := ruleByID[id]
	return Finding{RuleID: id, Severity: r.Sev, Title: r.Title, File: file, Line: line,
		Key: key, Evidence: evidence, Detail: detail, Fix: r.Fix}
}

// grade: start at 100, subtract per severity; any CRITICAL caps at D, any HIGH at C.
func grade(c map[string]int) (int, string) {
	score := 100 - c[SevCritical]*25 - c[SevHigh]*12 - c[SevMedium]*5 - c[SevLow]*1
	if score < 0 {
		score = 0
	}
	g := "F"
	switch {
	case score >= 97:
		g = "A+"
	case score >= 90:
		g = "A"
	case score >= 80:
		g = "B"
	case score >= 70:
		g = "C"
	case score >= 55:
		g = "D"
	}
	rank := map[string]int{"A+": 6, "A": 5, "B": 4, "C": 3, "D": 2, "F": 1}
	if c[SevCritical] > 0 && rank[g] > rank["D"] {
		g = "D"
	} else if c[SevHigh] > 0 && rank[g] > rank["C"] {
		g = "C"
	}
	return score, g
}

func gradeColor(g string) string {
	switch g {
	case "A+", "A":
		return col(g, GRN+B)
	case "B":
		return col(g, CY+B)
	case "C":
		return col(g, YLW+B)
	case "D":
		return col(g, OR+B)
	}
	return col(g, R+B)
}

// ====================================================================
//  RENDERING / EXPORT
// ====================================================================

func location(f Finding) string {
	loc := f.File
	if f.Line > 0 {
		loc += ":" + strconv.Itoa(f.Line)
	}
	return loc
}

func printReport(rep Report, warns []string) {
	sectionHeader("Scan Report")
	kv("Target", rep.Target)
	kv("Files scanned", strconv.Itoa(rep.Files))
	var cs []string
	for _, sv := range sevOrder {
		cs = append(cs, sevColor(fmt.Sprintf("%s %d", sv, rep.Counts[sv])))
	}
	kv("Findings", strings.Join(cs, col("  ·  ", DIM)))
	if rep.Unknown {
		kv("Posture", "no grade")
	} else {
		kv("Posture", gradeColor(rep.Grade)+col(fmt.Sprintf("  (score %d/100)", rep.Score), DIM))
	}
	if rep.Suppressed > 0 {
		kv("Accepted", fmt.Sprintf("%d (ignore file / baseline), listed in every saved report", rep.Suppressed))
	}
	if len(rep.Resolved) > 0 {
		kv("Resolved", fmt.Sprintf("%d of the baseline are gone", len(rep.Resolved)))
	}
	fmt.Println()
	for _, w := range warns {
		warnMsg(w)
	}
	if n := rep.note(); n != "" {
		warnMsg(n)
	}
	if rep.Unknown {
		return
	}
	if len(rep.Findings) == 0 && rep.Hidden == 0 {
		okMsg("No secrets or misconfigurations detected.")
		return
	}
	var rows [][]string
	for _, f := range rep.Findings {
		rows = append(rows, []string{sevColor(f.Severity), f.RuleID, truncLeft(location(f), 34),
			trunc(f.Key, 26), trunc(f.Evidence, 30)})
	}
	table([]string{"SEV", "RULE", "LOCATION", "KEY", "EVIDENCE"}, rows)
	fmt.Println()
	// one remediation line per rule that fired
	sectionHeader("What to do")
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		if seen[f.RuleID] || f.Severity == SevInfo {
			continue
		}
		seen[f.RuleID] = true
		fmt.Println("  " + sevColor(pad(f.Severity, 8)) + " " + col(f.Title, W+B))
		fmt.Println("           " + col("→ "+f.Fix, DIM))
	}
	notes := 0
	for _, f := range rep.Findings {
		if f.Detail != "" && sevRank[f.Severity] >= sevRank[SevHigh] {
			if notes == 0 {
				fmt.Println()
				sectionHeader("Details (HIGH and above)")
			}
			if notes++; notes > 25 {
				info("… more in the exported report")
				break
			}
			fmt.Println("  " + col("•", CY) + " " + col(location(f), W) + col("  "+f.Detail, DIM))
		}
	}
}

func exportTXT(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s v%s — %s\n", APPNAME, VERSION, TAGLINE)
	fmt.Fprintf(&b, "Target   : %s\nGenerated: %s\nFiles    : %d\nGrade    : %s (%d/100)\n", r.Target, r.Generated, r.Files, r.Grade, r.Score)
	if r.Suppressed > 0 {
		fmt.Fprintf(&b, "Accepted : %d (ignore file / baseline, not counted)\n", r.Suppressed)
		for _, f := range r.Accepted {
			fmt.Fprintf(&b, "  accepted %s  %s  %s\n", f.RuleID, location(f), f.Key)
		}
	}
	for _, x := range r.Resolved {
		fmt.Fprintf(&b, "  resolved %s\n", x)
	}
	if n := r.note(); n != "" {
		b.WriteString("Note     : " + n + "\n")
	}
	for _, sv := range sevOrder {
		fmt.Fprintf(&b, "  %-8s %d\n", sv, r.Counts[sv])
	}
	b.WriteString(strings.Repeat("-", 66) + "\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "[%s] %s  %s\n  at %s", f.Severity, f.RuleID, f.Title, location(f))
		if f.Key != "" {
			fmt.Fprintf(&b, "  key=%s", f.Key)
		}
		if f.Evidence != "" {
			fmt.Fprintf(&b, "  evidence=%s", f.Evidence)
		}
		b.WriteString("\n")
		if f.Detail != "" {
			fmt.Fprintf(&b, "  detail: %s\n", f.Detail)
		}
		if f.Fix != "" {
			fmt.Fprintf(&b, "  fix   : %s\n", f.Fix)
		}
	}
	return b.String()
}

func mdEsc(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "|", `\|`), "\n", " ") }

func exportMD(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s report\n\n", APPNAME)
	fmt.Fprintf(&b, "- **Target:** `%s`\n- **Generated:** %s\n- **Files scanned:** %d\n- **Grade:** %s (%d/100)\n\n", r.Target, r.Generated, r.Files, r.Grade, r.Score)
	b.WriteString("| Severity | Count |\n|---|---|\n")
	for _, sv := range sevOrder {
		fmt.Fprintf(&b, "| %s | %d |\n", sv, r.Counts[sv])
	}
	b.WriteString("\n| Sev | Rule | Location | Key | Evidence | Detail |\n|---|---|---|---|---|---|\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "| %s | %s | `%s` | %s | `%s` | %s |\n", f.Severity, f.RuleID, mdEsc(location(f)),
			mdEsc(f.Key), mdEsc(f.Evidence), mdEsc(f.Detail))
	}
	return b.String()
}

func exportJSON(r Report) string {
	b, _ := json.MarshalIndent(r, "", "  ")
	return string(b) + "\n"
}

func exportCSV(r Report) string {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write([]string{"severity", "rule_id", "title", "file", "line", "key", "evidence", "detail", "fix"})
	for _, f := range r.Findings {
		w.Write([]string{f.Severity, f.RuleID, f.Title, f.File, strconv.Itoa(f.Line), f.Key, f.Evidence, f.Detail, f.Fix})
	}
	w.Flush()
	return b.String()
}

func exportSARIF(r Report) string {
	level := func(s string) string {
		switch s {
		case SevCritical, SevHigh:
			return "error"
		case SevMedium:
			return "warning"
		}
		return "note"
	}
	used := map[string]bool{}
	var results []map[string]any
	for _, f := range r.Findings {
		used[f.RuleID] = true
		loc := map[string]any{"artifactLocation": map[string]any{"uri": filepath.ToSlash(f.File)}}
		if f.Line > 0 {
			loc["region"] = map[string]any{"startLine": f.Line}
		}
		msg := f.Title
		if f.Key != "" {
			msg += " (" + f.Key + ")"
		}
		if f.Detail != "" {
			msg += " — " + f.Detail
		}
		results = append(results, map[string]any{
			"ruleId": f.RuleID, "level": level(f.Severity),
			"message":   map[string]any{"text": msg},
			"locations": []any{map[string]any{"physicalLocation": loc}},
			"partialFingerprints": map[string]any{
				"oenvscan/v1": f.Fingerprint},
		})
	}
	var rules []map[string]any
	for _, ri := range ruleCatalog {
		if used[ri.ID] {
			rules = append(rules, map[string]any{"id": ri.ID, "name": ri.Title,
				"shortDescription":     map[string]any{"text": ri.Title},
				"help":                 map[string]any{"text": ri.Fix},
				"defaultConfiguration": map[string]any{"level": level(ri.Sev)}})
		}
	}
	if results == nil {
		results = []map[string]any{}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{"name": APPNAME, "version": VERSION,
				"informationUri": "https://" + WEBSITE, "rules": rules}},
			"results": results}},
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return string(b) + "\n"
}

func render(r Report, format string) (string, error) {
	switch strings.ToLower(format) {
	case "", "txt", "text":
		return exportTXT(r), nil
	case "md", "markdown":
		return exportMD(r), nil
	case "json":
		return exportJSON(r), nil
	case "csv":
		return exportCSV(r), nil
	case "sarif":
		return exportSARIF(r), nil
	case "html", "htm":
		return exportHTML(r), nil
	}
	return "", fmt.Errorf("unknown format %q (txt|md|json|csv|sarif|html)", format)
}

func writeOut(content, path string) error {
	if path == "" || path == "-" {
		fmt.Print(content)
		return nil
	}
	return os.WriteFile(path, []byte(content), 0o600)
}
