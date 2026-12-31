// ============================================================
//
//	OEnvScan — .env / Environment Secret & Misconfig Scanner
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only) — OWL suite
//
//	Finds hardcoded credentials, provider tokens and insecure settings in
//	.env / config files, the process environment and other processes'
//	environments, then weighs them by context: git exposure, file
//	permissions, template files, secret reuse and .env ↔ .env.example drift.
//	It has git-history scanning, a generic high-entropy rule,
//	baselines / .oenvscanignore and an opt-in --fix mode. Without --fix
//	nothing is modified; nothing is ever uploaded or validated online.
//
// ============================================================
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const APPNAME = "OEnvScan"

const SUITE = "Owl Secrets Suite"

const TAGLINE = ".env / Environment Secret & Misconfig Scanner"

const SUBLINE = "Secrets · Entropy · Git History · Perms · Drift · Baseline · Fix"

const VERSION = "2.0.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

// ====================================================================
//  INTERACTIVE TUI
// ====================================================================

var lastReport *Report

// ====================================================================
//  CLI
// ====================================================================

func usage() {
	banner()
	fmt.Print(`USAGE:
  OEnvScan [flags] [PATH ...]

  PATH may be files or directories (directories are walked for .env,
  .npmrc, .pypirc, .netrc, .git-credentials, *.tfvars, appsettings*.json,
  application*.properties, docker-compose.yml, ~/.aws/credentials …).
  With no PATH and no --env/--proc/--demo, the interactive TUI starts.

FLAGS:
  --env              Scan this process's environment
  --proc             Scan /proc/<pid>/environ of every readable process
  --format FMT       txt | md | json | csv | sarif | html
                     (default: from the ending of --output, else a coloured report)
  --output FILE      Write the report to FILE (mode 0600)
  --min-sev SEV      Hide findings below SEV (INFO|LOW|MEDIUM|HIGH|CRITICAL)
  --exclude PATTERN  Skip paths matching PATTERN (glob on name, or substring); repeatable
  --max-size BYTES   Skip files larger than this (default 4194304)
  --show-secrets     Print raw secret values instead of masked ones
  --no-git           Do not query git for tracked / ignored state

HISTORY & ENTROPY:
  --git-history      Also scan every commit of the repo (git log -p), incl. deleted secrets
  --history-max N    Commits to read (default 1000, 0 = all)
  --entropy-min F    Bits/char for the generic high-entropy rule (default 4.0)
  --no-entropy       Disable the generic high-entropy rule

BASELINE & IGNORE:
  --baseline FILE    Hide findings recorded in FILE (baseline or JSON report)
  --write-baseline FILE  Record the current findings as accepted
  --ignore-file FILE Extra ignore file (.oenvscanignore is picked up automatically)
                     lines: RULE-ID · path/glob · RULE-ID:glob · fp:<fingerprint>
                     inline: append "# oenvscan:ignore" to a line

FIX:
  --fix              Apply safe fixes: chmod 600, add to .gitignore, write a
                     sanitised .env.example where none exists
  --dry-run          With --fix: show the plan, change nothing

OTHER:
  --demo             Scan a synthetic demo project
  --selftest         Run the detection regression suite
  --no-color         Disable colours
  --version          Print version
  --help             Show this help

EXIT CODES:
  0 clean (nothing HIGH or above) · 1 error or nothing recognised
  3 HIGH/CRITICAL findings present

EXAMPLES:
  OEnvScan .
  OEnvScan --format sarif --output envscan.sarif ~/projects/api
  OEnvScan --proc --min-sev MEDIUM
  OEnvScan --env --format json | jq '.findings[].rule_id'
  OEnvScan --git-history --history-max 0 .
  OEnvScan . --write-baseline .oenvscan-baseline.json     # once
  OEnvScan . --baseline .oenvscan-baseline.json           # in CI: new findings only
  OEnvScan . --fix --dry-run
`)
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }

func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// parseInterleaved lets flags appear before or after positional paths.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func main() {
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.Usage = usage
	var excludes multiFlag
	fEnv := fs.Bool("env", false, "")
	fProc := fs.Bool("proc", false, "")
	fFormat := fs.String("format", "", "")
	fOutput := fs.String("output", "", "")
	fMinSev := fs.String("min-sev", "INFO", "")
	fMaxSize := fs.Int64("max-size", 4<<20, "")
	fShow := fs.Bool("show-secrets", false, "")
	fNoGit := fs.Bool("no-git", false, "")
	fDemo := fs.Bool("demo", false, "")
	fSelf := fs.Bool("selftest", false, "")
	fNoColor := fs.Bool("no-color", false, "")
	fVersion := fs.Bool("version", false, "")
	fHistory := fs.Bool("git-history", false, "")
	fHistMax := fs.Int("history-max", historyMax, "")
	fEntMin := fs.Float64("entropy-min", entropyMin, "")
	fNoEnt := fs.Bool("no-entropy", false, "")
	fBaseline := fs.String("baseline", "", "")
	fWriteBase := fs.String("write-baseline", "", "")
	fIgnore := fs.String("ignore-file", "", "")
	fFix := fs.Bool("fix", false, "")
	fDry := fs.Bool("dry-run", false, "")
	fs.Var(&excludes, "exclude", "")
	paths, err := parseInterleaved(fs, os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(1)
	}
	if *fNoColor {
		noColor = true
	}
	showSecrets = *fShow
	useGit = !*fNoGit
	historyMax, entropyMin, entropyOn = *fHistMax, *fEntMin, !*fNoEnt
	if *fVersion {
		fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, TAGLINE)
		return
	}
	if *fSelf {
		if runSelfTest() != 0 {
			os.Exit(1)
		}
		return
	}
	minSev := strings.ToUpper(*fMinSev)
	if _, ok := sevRank[minSev]; !ok {
		errMsg("unknown --min-sev " + *fMinSev)
		os.Exit(1)
	}
	if *fHistory && len(paths) == 0 {
		paths = []string{"."}
	}
	if len(paths) == 0 && !*fEnv && !*fProc && !*fDemo {
		mainMenu()
		return
	}

	var rep Report
	var warns []string
	if *fDemo {
		rep, warns, err = runDemo()
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
	} else {
		s := newScanner()
		s.maxSize = *fMaxSize
		s.excludes = excludes
		sp, err := loadSuppressor(paths, *fIgnore, *fBaseline)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		s.sup = sp
		var targets []string
		for _, p := range paths {
			if err := s.ScanFile(p); err != nil {
				errMsg(err.Error())
				os.Exit(1)
			}
			targets = append(targets, p)
		}
		if *fHistory {
			repos := map[string]bool{}
			for _, p := range paths {
				probe := p
				if fi, err := os.Stat(p); err == nil && fi.IsDir() {
					probe = filepath.Join(p, "_")
				}
				r := gitRoot(probe)
				if r == "" || repos[r] {
					continue
				}
				repos[r] = true
				n, err := s.ScanHistory(p)
				if err != nil {
					errMsg(err.Error())
					os.Exit(1)
				}
				targets = append(targets, fmt.Sprintf("git history of %s (%d commits)", relPath(r), n))
			}
			if len(repos) == 0 {
				warnMsg("--git-history: no git repository found under the given paths")
			}
		}
		if *fEnv {
			s.ScanEnviron("environ", os.Environ())
			targets = append(targets, "environ")
		}
		if *fProc {
			n, err := s.ScanProcs()
			if err != nil {
				errMsg(err.Error())
				os.Exit(1)
			}
			targets = append(targets, fmt.Sprintf("/proc (%d processes)", n))
		}
		rep = s.Finish(strings.Join(targets, ", "), minSev)
		warns = s.warns
	}
	if *fDemo && minSev != SevInfo {
		var keep []Finding
		for _, f := range rep.Findings {
			if sevRank[f.Severity] >= sevRank[minSev] {
				keep = append(keep, f)
			} else {
				rep.Hidden++
			}
		}
		if keep == nil {
			keep = []Finding{}
		}
		rep.Findings = keep
	}

	if *fWriteBase != "" {
		if err := writeBaseline(rep, *fWriteBase); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "baseline: %d finding(s) recorded in %s\n", len(rep.Findings), *fWriteBase)
	}
	if *fFormat == "" && *fOutput == "" {
		banner()
		printReport(rep, warns)
		if *fFix {
			fmt.Println()
			printFixes(planFixes(rep), !*fDry)
		}
	} else {
		out, err := render(rep, formatFor(*fFormat, *fOutput))
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		if err := writeOut(out, *fOutput); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		for _, w := range warns {
			fmt.Fprintln(os.Stderr, "warning: "+w)
		}
		if *fFix {
			for _, a := range planFixes(rep) {
				switch {
				case a.manual:
					fmt.Fprintln(os.Stderr, "fix (manual): "+a.desc)
				case *fDry:
					fmt.Fprintln(os.Stderr, "fix (plan): "+a.desc)
				case a.do() != nil:
					fmt.Fprintln(os.Stderr, "fix FAILED: "+a.desc)
				default:
					fmt.Fprintln(os.Stderr, "fixed: "+a.desc)
				}
			}
		}
	}
	if rep.Counts[SevCritical]+rep.Counts[SevHigh] > 0 {
		os.Exit(3)
	}
	if rep.Unknown {
		os.Exit(1)
	}
}
