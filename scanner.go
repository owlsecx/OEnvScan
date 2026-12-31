package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  SCANNER
// ====================================================================

type valueLoc struct {
	file, key string
	line      int
}

type scanner struct {
	findings []Finding
	files    int
	settings int                   // recognised settings: 0 means there was nothing to judge
	values   map[string][]valueLoc // secret value → where it appears (reuse detection)
	warns    []string
	maxSize  int64
	excludes []string
	sup      *suppressor // .oenvscanignore + --baseline (nil = none)
}

func newScanner() *scanner {
	return &scanner{values: map[string][]valueLoc{}, maxSize: 4 << 20}
}

// scanContent runs every line-level rule over one file's content.
func (s *scanner) scanContent(name string, data []byte, kind fileKind, template bool) []Finding {
	var out []Finding
	seenKey := map[string]int{}
	pemBody := rePEMBody.Match(data)
	for _, e := range parseLines(data, kind) {
		if strings.Contains(e.raw, "oenvscan:ignore") {
			continue
		}
		sigHit := false
		for _, sg := range signatures {
			for _, m := range sg.re.FindAllString(e.raw, -1) {
				if sg.id == "ENV-OPENAI-KEY" && strings.HasPrefix(m, "sk-ant-") {
					continue
				}
				f := newFinding(sg.id, name, e.line, e.key, mask(m), "")
				f.secret, f.vfp = true, fingerprint(m)
				switch sg.id {
				case "ENV-URL-CREDS":
					pw := ""
					if mm := reURLCreds.FindStringSubmatch(m); mm != nil {
						pw = mm[3]
					}
					f.Evidence = maskURL(m)
					if isVarRef(pw) || isPlaceholder(pw) || strings.HasPrefix(pw, "$") || template && isWeak(pw) {
						f.Severity, f.Title, f.secret = SevInfo, f.Title+" (placeholder password)", false
					} else if isWeak(pw) {
						f.Detail = "password is a well-known default"
					}
				case "ENV-PRIVATE-KEY":
					f.Evidence = m
					if !pemBody {
						f.Severity, f.Title, f.secret = SevInfo, f.Title+" (header only, no key body)", false
					}
				case "ENV-JWT":
					f.Detail = jwtSummary(m)
				}
				if f.secret && tokenPlaceholder(m) {
					f.Severity, f.Title, f.secret = SevInfo, f.Title+" (documentation/example value)", false
				}
				if f.secret && template {
					f.Severity = maxSev(f.Severity, SevHigh)
					f.Detail = strings.TrimSpace(f.Detail + " found in a template file, which is normally committed")
				}
				out = append(out, f)
				sigHit = true
			}
		}
		if !e.hasKV {
			continue
		}
		s.settings++
		key, val := e.key, e.val
		if kind == kindEnv {
			if prev, ok := seenKey[key]; ok {
				out = append(out, newFinding("ENV-DUP-KEY", name, e.line, key, "",
					fmt.Sprintf("also defined on line %d — this later value wins", prev)))
			}
			seenKey[key] = e.line
		}
		out = append(out, misconfig(name, e.line, key, val, template)...)
		if !isSecretKey(key, val) {
			if !sigHit && entropyOn {
				if f, ok := entropyFinding(name, e.line, key, val, template); ok {
					out = append(out, f)
				}
			}
			continue
		}
		if isVarRef(val) || isStructural(val) || reBoolNum.MatchString(val) && !strings.Contains(strings.ToUpper(key), "PASS") {
			continue
		}
		if len(val) >= 8 && !isPlaceholder(val) {
			s.values[val] = append(s.values[val], valueLoc{name, key, e.line})
		}
		if sigHit {
			continue
		}
		if f, ok := classifySecret(name, e.line, key, val, template); ok {
			if f.secret {
				f.vfp = fingerprint(val)
			}
			out = append(out, f)
		}
	}
	return collapseWordlist(name, out)
}

// misconfig checks insecure settings that are not secrets themselves.
func misconfig(name string, line int, key, val string, template bool) []Finding {
	var out []Finding
	uk := strings.Join(keyTokens(key), "_")
	add := func(id, detail string) {
		f := newFinding(id, name, line, key, val, detail)
		if template {
			f.Severity, f.Detail = SevLow, strings.TrimSpace(detail+" (template default)")
		}
		out = append(out, f)
	}
	switch {
	case uk == "NODE_TLS_REJECT_UNAUTHORIZED" && falsy(val):
		add("ENV-TLS-OFF", "Node.js accepts any certificate for every HTTPS request")
	case uk == "PYTHONHTTPSVERIFY" && falsy(val):
		add("ENV-TLS-OFF", "Python stdlib HTTPS verification disabled process-wide")
	case reTLSVerify.MatchString(uk) && falsy(val):
		add("ENV-TLS-OFF", "certificate verification switched off — MITM risk")
	case reTLSSkip.MatchString(uk) && truthy(val):
		add("ENV-TLS-OFF", "insecure TLS mode enabled — MITM risk")
	}
	if reDebugKey.MatchString(uk) && truthy(val) && !template {
		add("ENV-DEBUG", "debug output / consoles exposed if this reaches production")
	}
	if (strings.Contains(uk, "CORS") || strings.Contains(uk, "ORIGIN")) && strings.Contains(val, "*") &&
		!strings.Contains(val, ".") {
		add("ENV-CORS", "any origin may make credentialed cross-site requests")
	}
	if (strings.HasSuffix(uk, "ALLOWED_HOSTS") || strings.HasSuffix(uk, "TRUSTED_HOSTS")) && strings.TrimSpace(val) == "*" {
		add("ENV-HOSTS", "Host header is not validated")
	}
	if reCookieFlag.MatchString(uk) && falsy(val) {
		add("ENV-COOKIE", "session cookie sent without the protective flag")
	}
	if strings.Contains(val, "://") && reDBSSLOff.MatchString(val) {
		f := newFinding("ENV-DB-SSL-OFF", name, line, key, maskURL(val), "connection string disables TLS")
		out = append(out, f)
	}
	return out
}

// jwtSummary decodes the JWT header/payload for the detail column.
func jwtSummary(tok string) string {
	parts := strings.Split(tok, ".")
	dec := func(s string) map[string]any {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return nil
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		return m
	}
	h, p := dec(parts[0]), dec(parts[1])
	var bits []string
	if h != nil {
		if alg, ok := h["alg"].(string); ok {
			bits = append(bits, "alg="+alg)
			if strings.EqualFold(alg, "none") {
				bits = append(bits, "UNSIGNED")
			}
		}
	}
	if p != nil {
		if exp, ok := p["exp"].(float64); ok {
			t := time.Unix(int64(exp), 0).UTC()
			state := "valid until "
			if t.Before(time.Now()) {
				state = "expired "
			}
			bits = append(bits, state+t.Format("2006-01-02"))
		} else {
			bits = append(bits, "no exp (never expires)")
		}
	}
	return strings.Join(bits, ", ")
}

// fileContext adds git / permission findings for a file that held secrets.
func (s *scanner) fileContext(path string, fs []Finding, template bool) []Finding {
	nsec := 0
	for _, f := range fs {
		if f.secret && sevRank[f.Severity] >= sevRank[SevMedium] {
			nsec++
		}
	}
	if nsec == 0 {
		return nil
	}
	var out []Finding
	if fi, err := os.Stat(path); err == nil && !template {
		mode := fi.Mode().Perm()
		switch {
		case mode&0o004 != 0:
			out = append(out, newFinding("ENV-PERM-WORLD", path, 0, "", fmt.Sprintf("mode %04o", mode),
				fmt.Sprintf("%d secret(s) readable by every local user", nsec)))
		case mode&0o040 != 0:
			out = append(out, newFinding("ENV-PERM-GROUP", path, 0, "", fmt.Sprintf("mode %04o", mode),
				fmt.Sprintf("%d secret(s) readable by the file's group", nsec)))
		}
	}
	gs := gitStatusOf(path)
	switch {
	case gs.tracked:
		out = append(out, newFinding("ENV-GIT-TRACKED", path, 0, "", "git ls-files",
			fmt.Sprintf("%d secret(s) in a committed file — history keeps them even after deletion", nsec)))
	case gs.inRepo && !gs.ignored && !template:
		out = append(out, newFinding("ENV-GIT-UNIGNORED", path, 0, "", "git check-ignore",
			fmt.Sprintf("%d secret(s); `git add .` would commit them", nsec)))
	}
	return out
}

func (s *scanner) excluded(path string) bool {
	for _, pat := range s.excludes {
		if ok, _ := filepath.Match(pat, filepath.Base(path)); ok {
			return true
		}
		if strings.Contains(path, pat) {
			return true
		}
	}
	return false
}

// ScanFile scans one file (any name — explicit paths are never filtered).
func (s *scanner) ScanFile(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return s.ScanTree(path)
	}
	if fi.Size() > s.maxSize {
		s.warns = append(s.warns, fmt.Sprintf("%s skipped (%d bytes > max)", path, fi.Size()))
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if bytes.IndexByte(data, 0) >= 0 {
		s.warns = append(s.warns, path+" skipped (binary)")
		return nil
	}
	s.files++
	tmpl := isTemplate(path)
	fs := s.scanContent(path, data, kindOf(path), tmpl)
	fs = append(fs, s.fileContext(path, fs, tmpl)...)
	s.findings = append(s.findings, fs...)
	s.drift(path)
	return nil
}

// ScanTree walks root for env / credential files.
func (s *scanner) ScanTree(root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			s.warns = append(s.warns, err.Error())
			return nil
		}
		if d.IsDir() {
			if path != root && (skipDirs[d.Name()] || s.excluded(path)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !isTargetFile(path) || s.excluded(path) {
			return nil
		}
		if err := s.ScanFile(path); err != nil {
			s.warns = append(s.warns, err.Error())
		}
		return nil
	})
}

// ScanEnviron scans KEY=VALUE pairs from a process environment.
func (s *scanner) ScanEnviron(label string, env []string) {
	var buf bytes.Buffer
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		buf.WriteString(k + "=" + strconv.Quote(v) + "\n")
	}
	s.files++
	fs := s.scanContent(label, buf.Bytes(), kindEnv, false)
	for i := range fs {
		fs[i].Line = 0 // line numbers of the synthetic buffer mean nothing
	}
	s.findings = append(s.findings, fs...)
}

// ScanProcs reads /proc/<pid>/environ for every process this user can read.
// Identical findings across processes are collapsed into one.
func (s *scanner) ScanProcs() (int, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return 0, err
	}
	n := 0
	seen := map[string]int{}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "environ"))
		if err != nil || len(data) == 0 {
			continue
		}
		comm, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		label := fmt.Sprintf("pid %d (%s)", pid, strings.TrimSpace(string(comm)))
		n++
		var env []string
		for _, kv := range bytes.Split(data, []byte{0}) {
			if len(kv) > 0 {
				env = append(env, string(kv))
			}
		}
		sub := newScanner()
		sub.ScanEnviron(label, env)
		for _, f := range sub.findings {
			k := f.RuleID + "|" + f.Key + "|" + f.Evidence
			if i, ok := seen[k]; ok {
				s.findings[i].Detail = bumpProcCount(s.findings[i].Detail)
				continue
			}
			seen[k] = len(s.findings)
			f.Line = 0
			s.findings = append(s.findings, f)
		}
		s.settings += sub.settings
		for v, locs := range sub.values {
			s.values[v] = append(s.values[v], locs...)
		}
	}
	s.files += n
	return n, nil
}

var reProcCount = regexp.MustCompile(`\(\+(\d+) more processes?\)$`)

func bumpProcCount(d string) string {
	if m := reProcCount.FindStringSubmatch(d); m != nil {
		n, _ := strconv.Atoi(m[1])
		return strings.TrimSpace(reProcCount.ReplaceAllString(d, "")) + fmt.Sprintf(" (+%d more processes)", n+1)
	}
	return strings.TrimSpace(d + " (+1 more process)")
}

// drift compares a .env with its sibling template (.env.example etc.).
func (s *scanner) drift(path string) {
	if kindOf(path) != kindEnv || isTemplate(path) {
		return
	}
	dir := filepath.Dir(path)
	for _, t := range templateNames {
		tp := filepath.Join(dir, t)
		if _, err := os.Stat(tp); err == nil {
			s.findings = append(s.findings, compareDrift(path, tp)...)
			return
		}
	}
}

func envKeys(path string) (map[string]int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	keys := map[string]int{}
	for _, e := range parseLines(data, kindEnv) {
		if e.hasKV {
			if _, ok := keys[e.key]; !ok {
				keys[e.key] = e.line
			}
		}
	}
	return keys, nil
}

func compareDrift(envPath, tmplPath string) []Finding {
	ek, err1 := envKeys(envPath)
	tk, err2 := envKeys(tmplPath)
	if err1 != nil || err2 != nil {
		return nil
	}
	var out []Finding
	for k, ln := range tk {
		if _, ok := ek[k]; !ok {
			out = append(out, newFinding("ENV-DRIFT-MISSING", envPath, 0, k, "",
				fmt.Sprintf("declared in %s:%d", filepath.Base(tmplPath), ln)))
		}
	}
	for k, ln := range ek {
		if _, ok := tk[k]; !ok {
			out = append(out, newFinding("ENV-DRIFT-UNDOC", envPath, ln, k, "",
				"not in "+filepath.Base(tmplPath)))
		}
	}
	return out
}

// Finish adds cross-file findings (reuse), filters, sorts and grades.
func (s *scanner) Finish(target, minSev string) Report {
	vals := make([]string, 0, len(s.values))
	for v := range s.values {
		vals = append(vals, v)
	}
	sort.Strings(vals)
	for _, v := range vals {
		locs := s.values[v]
		keys := map[string]bool{}
		for _, l := range locs {
			keys[l.key] = true
		}
		if len(keys) < 2 {
			continue
		}
		var where []string
		for _, l := range locs {
			w := l.key + "@" + filepath.Base(l.file)
			if l.line > 0 {
				w += ":" + strconv.Itoa(l.line)
			}
			where = append(where, w)
		}
		f := newFinding("ENV-REUSE", locs[0].file, locs[0].line, locs[0].key, mask(v),
			fmt.Sprintf("value #%s shared by %d keys: %s", fingerprint(v), len(keys), strings.Join(uniq(where), ", ")))
		s.findings = append(s.findings, f)
	}
	var fs, accepted []Finding
	counts, hidden := map[string]int{}, 0
	for _, f := range s.findings {
		f.Fingerprint = findingFP(f)
		if s.sup.match(f) {
			accepted = append(accepted, f)
			continue
		}
		counts[f.Severity]++
		if sevRank[f.Severity] >= sevRank[minSev] {
			fs = append(fs, f)
		} else {
			hidden++
		}
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if sevRank[fs[i].Severity] != sevRank[fs[j].Severity] {
			return sevRank[fs[i].Severity] > sevRank[fs[j].Severity]
		}
		if fs[i].File != fs[j].File {
			return fs[i].File < fs[j].File
		}
		return fs[i].Line < fs[j].Line
	})
	if fs == nil {
		fs = []Finding{}
	}
	rep := Report{Tool: APPNAME, Version: VERSION, Target: target, Files: s.files, Suppressed: len(accepted), Accepted: accepted,
		Hidden: hidden, Resolved: s.sup.resolved(),
		Generated: time.Now().UTC().Format(time.RFC3339), Findings: fs, Counts: map[string]int{}}
	for _, sv := range sevOrder {
		rep.Counts[sv] = counts[sv]
	}
	rep.Score, rep.Grade = grade(rep.Counts)
	if s.settings == 0 && len(s.findings) == 0 {
		rep.Unknown, rep.Score, rep.Grade = true, 0, "N/A"
	}
	return rep
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
