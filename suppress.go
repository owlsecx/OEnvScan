package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

type ignoreRule struct {
	rule, glob string // either may be empty
}

// suppressor hides accepted findings. Sources: .oenvscanignore files
// (rule ids, path globs, RULE:glob, fp:<fingerprint>) and a --baseline file.
type suppressor struct {
	rules    []ignoreRule
	fps      map[string]bool
	sources  []string
	baseline int
	known    map[string]string // fingerprint of the baseline → what it was
	seen     map[string]bool
}

var reRuleID = regexp.MustCompile(`^ENV-[A-Z0-9-]+$`)

func (sp *suppressor) loadIgnore(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if sp.fps == nil {
		sp.fps = map[string]bool{}
	}
	for _, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimSpace(ln)
		if i := strings.Index(ln, " #"); i >= 0 {
			ln = strings.TrimSpace(ln[:i])
		}
		switch {
		case ln == "" || strings.HasPrefix(ln, "#"):
		case strings.HasPrefix(ln, "fp:"):
			sp.fps[strings.TrimSpace(ln[3:])] = true
		case reRuleID.MatchString(ln):
			sp.rules = append(sp.rules, ignoreRule{rule: ln})
		default:
			r, g, ok := strings.Cut(ln, ":")
			if ok && reRuleID.MatchString(r) {
				sp.rules = append(sp.rules, ignoreRule{rule: r, glob: g})
			} else {
				sp.rules = append(sp.rules, ignoreRule{glob: ln})
			}
		}
	}
	sp.sources = append(sp.sources, path)
	return nil
}

// loadBaseline accepts a baseline written by --write-baseline or any
// OEnvScan JSON report (its findings[].fingerprint).
func (sp *suppressor) loadBaseline(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc struct {
		Fingerprints []struct {
			FP   string `json:"fp"`
			Rule string `json:"rule"`
			File string `json:"file"`
			Key  string `json:"key"`
		} `json:"fingerprints"`
		Findings []Finding `json:"findings"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("%s: not an OEnvScan baseline / JSON report: %v", path, err)
	}
	if sp.fps == nil {
		sp.fps = map[string]bool{}
	}
	if doc.Fingerprints == nil && doc.Findings == nil {
		return fmt.Errorf("%s: not an OEnvScan baseline / JSON report", path)
	}
	sp.known = map[string]string{}
	for _, f := range doc.Fingerprints {
		sp.fps[f.FP] = true
		sp.known[f.FP] = strings.TrimSpace(f.Rule + "  " + f.File + "  " + f.Key)
		sp.baseline++
	}
	for _, f := range doc.Findings {
		if f.Fingerprint != "" {
			sp.fps[f.Fingerprint] = true
			sp.known[f.Fingerprint] = strings.TrimSpace(f.RuleID + "  " + relPath(f.File) + "  " + f.Key)
			sp.baseline++
		}
	}
	sp.sources = append(sp.sources, path)
	return nil
}

func globMatch(g, p string) bool {
	g = filepath.ToSlash(strings.TrimPrefix(g, "./"))
	if ok, _ := filepath.Match(g, p); ok {
		return true
	}
	if ok, _ := filepath.Match(g, path.Base(p)); ok {
		return true
	}
	// a directory pattern ("tests/fixtures/") covers everything below it
	d := strings.TrimSuffix(g, "/") + "/"
	return strings.HasPrefix(p, d) || strings.Contains(p, "/"+d)
}

// resolved lists the baseline entries that no longer exist.
func (sp *suppressor) resolved() []string {
	if sp == nil {
		return nil
	}
	var out []string
	for fp, what := range sp.known {
		if !sp.seen[fp] {
			out = append(out, what)
		}
	}
	sort.Strings(out)
	return out
}

func (sp *suppressor) match(f Finding) bool {
	if sp == nil {
		return false
	}
	if sp.fps[f.Fingerprint] {
		if sp.seen == nil {
			sp.seen = map[string]bool{}
		}
		sp.seen[f.Fingerprint] = true
		return true
	}
	p := filepath.ToSlash(relPath(f.File))
	for _, r := range sp.rules {
		if r.rule != "" && r.rule != f.RuleID {
			continue
		}
		if r.glob == "" || globMatch(r.glob, p) {
			return true
		}
	}
	return false
}

// loadSuppressor collects .oenvscanignore from the working directory, every
// scanned directory and its git root, plus an explicit ignore file / baseline.
func loadSuppressor(roots []string, ignoreFile, baseline string) (*suppressor, error) {
	sp := &suppressor{fps: map[string]bool{}}
	seen := map[string]bool{}
	try := func(dir string) {
		p, _ := filepath.Abs(filepath.Join(dir, ".oenvscanignore"))
		if seen[p] {
			return
		}
		seen[p] = true
		if _, err := os.Stat(p); err == nil {
			_ = sp.loadIgnore(p)
		}
	}
	try(".")
	for _, r := range roots {
		dir := r
		if fi, err := os.Stat(r); err == nil && !fi.IsDir() {
			dir = filepath.Dir(r)
		}
		try(dir)
		if g := gitRoot(filepath.Join(dir, "_")); g != "" {
			try(g)
		}
	}
	if ignoreFile != "" {
		if err := sp.loadIgnore(ignoreFile); err != nil {
			return nil, err
		}
	}
	if baseline != "" {
		if err := sp.loadBaseline(baseline); err != nil {
			return nil, err
		}
	}
	if len(sp.sources) == 0 {
		return nil, nil
	}
	return sp, nil
}

func writeBaseline(r Report, out string) error {
	type ent struct {
		FP   string `json:"fp"`
		Rule string `json:"rule"`
		File string `json:"file"`
		Key  string `json:"key,omitempty"`
	}
	doc := struct {
		Tool         string `json:"tool"`
		Version      string `json:"version"`
		Created      string `json:"created"`
		Fingerprints []ent  `json:"fingerprints"`
	}{APPNAME, VERSION, time.Now().UTC().Format(time.RFC3339), []ent{}}
	for _, f := range r.Findings {
		doc.Fingerprints = append(doc.Fingerprints, ent{f.Fingerprint, f.RuleID, relPath(f.File), f.Key})
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return os.WriteFile(out, append(b, '\n'), 0o600)
}
