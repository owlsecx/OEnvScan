package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OEnvScan finds leaked secrets and risky settings in .env files and other environment / credential files: API keys, cloud credentials, database URLs with passwords, private keys, JWT secrets and more. It recognises provider formats (AWS, GitHub, Stripe, Slack, Google ...) and also flags random-looking high-entropy values.",
	"Besides secrets it checks file permissions (world-readable), whether the file is committed to git or missing from .gitignore, debug / insecure settings, and secrets that are still in old git commits even after they were deleted. Secret values are masked in the output.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Scans are [1] to [5]. Options [9], [10] and [11] then work on the last scan. [H] opens this help, [0] or a blank line quits.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Scan a file: enter the path of one file, e.g. .env, config.yml or docker-compose.yml."},
	{"2", "Scan a directory tree: enter a folder (blank = current folder). Finds and scans every env / credential file under it."},
	{"3", "Scan this process env: checks the environment variables this shell passed to OEnvScan."},
	{"4", "Scan running processes: reads /proc/<pid>/environ of every process you are allowed to read (run as root to see all)."},
	{"5", "Scan git history: enter the repository path (blank = .) and how many commits to check (0 = all). Finds secrets that were committed in the past, even if deleted since. Those secrets must be rotated."},
	{"6", "Compare .env ↔ template: enter the .env path and its template (blank = .env.example next to it). Lists keys missing from either side."},
	{"7", "Token / entropy check: paste one value. Shows its entropy, strength and which provider format it matches. The value is not stored."},
	{"8", "Rule catalog: every detection rule with its severity and how to fix it."},
	{"9", "Fix last scan: shows the safe fixes (chmod 600, add to .gitignore, write a sanitised .env.example) and asks y/N before changing anything."},
	{"10", "Save baseline: saves the last scan's findings as accepted (blank = .oenvscan-baseline.json). In CI, --baseline then reports only NEW findings."},
	{"11", "Export last report: choose txt, md, json, csv or sarif and an output file (blank = print to screen)."},
	{"12", "Run demo: creates a sample project in a temp folder and scans it."},
	{"13", "Self-test: the built-in detection regression suite."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "To silence a false positive, add  # oenvscan:ignore  at the end of that line, or put it in a .oenvscanignore file."},
	{"*", "A secret that was ever committed is compromised. Removing it from the file is not enough: rotate it."},
	{"*", "--show-secrets prints the real values instead of masked ones. Avoid it on shared screens and in CI logs."},
}

func owlHelpCLI() { usage() }
