package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type tuiAction struct {
	name, desc string
	fn         func()
}

var tuiActions []tuiAction

func init() {
	tuiActions = []tuiAction{
		{"Scan a file", "secrets · misconfig · perms · git", uiScanFile},
		{"Scan a directory tree", "find every env / credential file", uiScanTree},
		{"Scan this process env", "variables inherited by this shell", uiScanEnv},
		{"Scan running processes", "/proc/<pid>/environ you can read", uiScanProcs},
		{"Scan git history", "secrets in past commits, even deleted", uiHistory},
		{"Compare .env ↔ template", "missing / undocumented keys", uiDrift},
		{"Token / entropy check", "strength + provider format", uiToken},
		{"Rule catalog", "every rule, severity and fix", uiCatalog},
		{"Fix last scan", "chmod · .gitignore · sanitised template", uiFix},
		{"Save baseline", "accept last scan's findings for CI", uiBaseline},
		{"Export last report", "txt · md · json · csv · sarif · html", uiExport},
		{"Run demo", "synthetic project in a temp dir", uiDemo},
		{"Self-test", "built-in detection regression suite", uiSelfTest},
	}
}

func mainMenu() {
	for {
		clear()
		banner()
		fmt.Println("  " + col("⬡  Main Menu", B+CY))
		fmt.Println()
		for i, a := range tuiActions {
			fmt.Println("  " + col(pad(fmt.Sprintf("[%d]", i+1), 4), CY+B) + "  " +
				col(pad(a.name, 26), W) + col("─ "+a.desc, DIM))
		}
		fmt.Println()
		fmt.Println("  " + col(pad("[H]", 4), YLW+B) + "  " + col(pad("Help & Usage", 26), W) + col("─ How to use, every option, CLI flags & examples", DIM))
		fmt.Println("  " + col(pad("[0]", 4), R+B) + "  " + col(pad("Exit", 26), W) + col("─ Quit "+APPNAME, DIM))
		fmt.Println()
		rule()
		c := strings.TrimLeft(prompt("Select option"), "0")
		if c == "" {
			okMsg("Goodbye.")
			return
		}
		if strings.EqualFold(c, "h") || strings.EqualFold(c, "help") || c == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(c)
		if err != nil || n < 1 || n > len(tuiActions) {
			errMsg("Unknown option")
			pause()
			continue
		}
		clear()
		banner()
		tuiActions[n-1].fn()
		pause()
	}
}

// finishUI applies any .oenvscanignore found next to the scanned roots.
func finishUI(s *scanner, target string, roots ...string) {
	if sp, err := loadSuppressor(roots, "", ""); err == nil && sp != nil {
		s.sup = sp
		info("ignore rules: " + strings.Join(sp.sources, ", "))
	}
	rep := s.Finish(target, SevInfo)
	lastReport = &rep
	printReport(rep, s.warns)
}

func uiScanFile() {
	sectionHeader("Scan a File")
	p := prompt("file path")
	if p == "" {
		return
	}
	s := newScanner()
	if err := s.ScanFile(p); err != nil {
		errMsg(err.Error())
		return
	}
	finishUI(s, p, p)
}

func uiScanTree() {
	sectionHeader("Scan a Directory Tree")
	root := prompt("directory (blank = .)")
	if root == "" {
		root = "."
	}
	s := newScanner()
	info("walking " + root + " …")
	if err := s.ScanTree(root); err != nil {
		errMsg(err.Error())
		return
	}
	finishUI(s, root, root)
}

func uiHistory() {
	sectionHeader("Scan Git History")
	root := prompt("repository path (blank = .)")
	if root == "" {
		root = "."
	}
	if v := prompt(fmt.Sprintf("max commits (blank = %d, 0 = all)", historyMax)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			historyMax = n
		}
	}
	s := newScanner()
	info("reading git log -p …")
	n, err := s.ScanHistory(root)
	if err != nil {
		errMsg(err.Error())
		return
	}
	finishUI(s, fmt.Sprintf("git history of %s (%d commits)", root, n), root)
}

func uiFix() {
	sectionHeader("Fix Last Scan")
	if lastReport == nil {
		warnMsg("Run a scan first.")
		return
	}
	fx := planFixes(*lastReport)
	printFixes(fx, false)
	auto := 0
	for _, a := range fx {
		if !a.manual {
			auto++
		}
	}
	if auto == 0 {
		return
	}
	fmt.Println()
	if a := strings.ToLower(prompt(fmt.Sprintf("apply %d change(s)? [y/N]", auto))); a != "y" && a != "yes" {
		info("nothing changed")
		return
	}
	fmt.Println()
	printFixes(fx, true)
}

func uiBaseline() {
	sectionHeader("Save Baseline")
	if lastReport == nil {
		warnMsg("Run a scan first.")
		return
	}
	out := prompt("baseline file (blank = .oenvscan-baseline.json)")
	if out == "" {
		out = ".oenvscan-baseline.json"
	}
	if err := writeBaseline(*lastReport, out); err != nil {
		errMsg(err.Error())
		return
	}
	okMsg(fmt.Sprintf("%d finding(s) baselined → %s", len(lastReport.Findings), out))
	info("use it with: OEnvScan --baseline " + out + " PATH")
}

func uiScanEnv() {
	sectionHeader("Scan This Process Environment")
	s := newScanner()
	s.ScanEnviron("environ", os.Environ())
	finishUI(s, fmt.Sprintf("process environment (%d vars)", len(os.Environ())))
}

func uiScanProcs() {
	sectionHeader("Scan Running Processes")
	s := newScanner()
	n, err := s.ScanProcs()
	if err != nil {
		errMsg(err.Error())
		return
	}
	finishUI(s, fmt.Sprintf("/proc environ of %d readable processes", n))
}

func uiDrift() {
	sectionHeader("Compare .env ↔ Template")
	e := prompt(".env path")
	t := prompt("template path (blank = .env.example next to it)")
	if t == "" {
		t = filepath.Join(filepath.Dir(e), ".env.example")
	}
	if _, err := os.Stat(e); err != nil {
		errMsg(err.Error())
		return
	}
	if _, err := os.Stat(t); err != nil {
		errMsg(err.Error())
		return
	}
	s := newScanner()
	s.files = 2
	s.findings = compareDrift(e, t)
	s.settings = 1
	finishUI(s, e+" ↔ "+t)
}

func uiToken() {
	sectionHeader("Token / Entropy Check")
	v := prompt("value to assess (not stored)")
	if v == "" {
		return
	}
	t := assessToken(v)
	fmt.Println()
	kv("Length", strconv.Itoa(t.length))
	kv("Charset", fmt.Sprintf("%d symbols", t.charset))
	kv("Entropy", fmt.Sprintf("%.3f bits/char", t.entropy))
	kv("Strength", fmt.Sprintf("%.0f bits  %s", t.bits, entropyBar(t.bits)))
	kv("Verdict", sevColor(t.severity)+"  "+col(t.verdict, W))
}

func uiCatalog() {
	sectionHeader("Rule Catalog")
	var rows [][]string
	for _, r := range ruleCatalog {
		rows = append(rows, []string{r.ID, sevColor(r.Sev), trunc(r.Title, 40)})
	}
	table([]string{"RULE", "SEV", "TITLE"}, rows)
	fmt.Println()
	info("Context escalates findings: committed to git → CRITICAL, world-readable → HIGH,")
	info("real secrets inside .env.example / templates → at least HIGH.")
}

func uiExport() {
	sectionHeader("Export Last Report")
	if lastReport == nil {
		warnMsg("Run a scan first.")
		return
	}
	f := prompt("format [txt|md|json|csv|sarif|html, blank = from the file name]")
	out := prompt("output file (blank = stdout)")
	s, err := render(*lastReport, formatFor(f, out))
	if err != nil {
		errMsg(err.Error())
		return
	}
	if err := writeOut(s, out); err != nil {
		errMsg(err.Error())
		return
	}
	if out != "" {
		okMsg("wrote " + out + " (mode 0600)")
	}
}

func uiDemo() {
	sectionHeader("Demo — synthetic project")
	rep, warns, err := runDemo()
	if err != nil {
		errMsg(err.Error())
		return
	}
	lastReport = &rep
	printReport(rep, warns)
}

func uiSelfTest() {
	sectionHeader("Self-Test")
	runSelfTest()
}
