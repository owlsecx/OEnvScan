package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ====================================================================
//  GIT HISTORY
// ====================================================================

var historyMax = 1000

// sigIDs: provider-format rules, precise enough to run on any file in history
// (source code included); key/value rules only run on env/config files.
var sigIDs = func() map[string]bool {
	m := map[string]bool{}
	for _, sg := range signatures {
		m[sg.id] = true
	}
	return m
}()

var reHunk = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

// histChunk is the lines one commit added to one file.
type histChunk struct {
	commit, author, date, path string
	lines                      []string
	nums                       []int
}

type histHit struct {
	idx  int // index into s.findings
	path string
}

var reTestPath = regexp.MustCompile(`(?i)(?:^|/)(?:tests?|spec|fixtures?|testdata|__tests__|mocks?)(?:/|$)|_test\.|\.test\.|\.spec\.`)

// isTestPath: fixtures in test trees are usually fake; they keep their
// native severity instead of being escalated like a real leak.
func isTestPath(p string) bool { return reTestPath.MatchString(filepath.ToSlash(p)) }

func inSkipDir(p string) bool {
	for _, part := range strings.Split(filepath.ToSlash(p), "/") {
		if skipDirs[part] {
			return true
		}
	}
	return false
}

// ScanHistory reads `git log -p` of the repository holding root and reports
// every secret any commit added — including ones later deleted, which every
// clone still carries. Returns the number of commits read.
func (s *scanner) ScanHistory(root string) (int, error) {
	bin, err := exec.LookPath("git")
	if err != nil {
		return 0, errors.New("git not found in PATH")
	}
	probe := root
	if fi, err := os.Stat(root); err == nil && fi.IsDir() {
		probe = filepath.Join(root, "_")
	}
	repo := gitRoot(probe)
	if repo == "" {
		return 0, fmt.Errorf("%s is not inside a git repository", root)
	}
	args := []string{"-C", repo, "-c", "core.quotepath=off", "log", "--all", "-p", "-U0", "--no-color",
		"--no-ext-diff", "--no-textconv", "--no-renames", "--diff-filter=AM", "--format=%x01C %H%x09%an%x09%ad", "--date=short"}
	if historyMax > 0 {
		args = append(args, fmt.Sprintf("--max-count=%d", historyMax))
	}
	cmd := gitCommand(bin, args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	disp := relPath(repo)
	hits := map[string]histHit{}
	var cur histChunk
	commits, next, inHeader := 0, 0, false
	flush := func() {
		if cur.path != "" && len(cur.lines) > 0 {
			s.historyChunk(disp, cur, hits)
		}
		cur.lines, cur.nums = nil, nil
	}
	rd := bufio.NewReaderSize(pipe, 1<<16)
	for {
		l, rerr := rd.ReadString('\n')
		l = strings.TrimRight(l, "\r\n")
		switch {
		case strings.HasPrefix(l, "\x01C "):
			flush()
			p := strings.SplitN(l[3:], "\t", 3)
			for len(p) < 3 {
				p = append(p, "")
			}
			cur = histChunk{commit: p[0], author: p[1], date: p[2]}
			commits++
		case strings.HasPrefix(l, "diff --git "):
			flush()
			cur.path, inHeader = "", true
		case inHeader && strings.HasPrefix(l, "+++ "):
			cur.path = ""
			if p := l[4:]; p != "/dev/null" {
				// git appends a tab to paths containing spaces
				cur.path = strings.TrimPrefix(strings.TrimSuffix(p, "\t"), "b/")
			}
		case strings.HasPrefix(l, "@@"):
			inHeader = false
			if m := reHunk.FindStringSubmatch(l); m != nil {
				next, _ = strconv.Atoi(m[1])
			}
		case !inHeader && strings.HasPrefix(l, "+"):
			if cur.path != "" && len(l) <= 8192 {
				cur.lines = append(cur.lines, l[1:])
				cur.nums = append(cur.nums, next)
			}
			next++
		}
		if rerr != nil {
			break
		}
	}
	flush()
	if err := cmd.Wait(); err != nil && commits == 0 {
		return 0, fmt.Errorf("git log: %v (empty repository?)", err)
	}
	// is each secret still in HEAD, or only in history?
	head := map[string]map[string]bool{}
	for _, h := range hits {
		vf, ok := head[h.path]
		if !ok {
			vf = map[string]bool{}
			if data, err := gitCommand(bin, "-C", repo, "show", "--no-textconv", "HEAD:"+h.path).Output(); err == nil {
				kind := kindRaw
				if isTargetFile(h.path) {
					kind = kindOf(h.path)
				}
				for _, f := range newScanner().scanContent(h.path, data, kind, isTemplate(h.path)) {
					vf[f.vfp] = true
				}
			} else {
				vf = nil // file no longer exists at HEAD
			}
			head[h.path] = vf
		}
		f := &s.findings[h.idx]
		if vf[f.vfp] {
			f.Detail += " — still present in HEAD"
		} else if vf == nil {
			f.Detail += " — file deleted since, but every clone still has it"
		} else {
			f.Detail += " — removed from HEAD, but every clone still has it"
		}
	}
	s.files++
	return commits, nil
}

// historyChunk scans what one commit added to one file. git log runs newest
// first, so a later sighting of the same secret moves it to an older commit:
// the finding names the commit that introduced it.
func (s *scanner) historyChunk(repo string, c histChunk, hits map[string]histHit) {
	if s.excluded(c.path) || inSkipDir(c.path) {
		return
	}
	target := isTargetFile(c.path)
	kind := kindRaw
	if target {
		kind = kindOf(c.path)
	}
	for _, f := range newScanner().scanContent(c.path, []byte(strings.Join(c.lines, "\n")), kind, isTemplate(c.path)) {
		if !f.secret || f.vfp == "" || !target && !sigIDs[f.RuleID] {
			continue
		}
		short := c.commit
		if len(short) > 10 {
			short = short[:10]
		}
		line := 0
		if f.Line >= 1 && f.Line <= len(c.nums) {
			line = c.nums[f.Line-1]
		}
		sev, what := f.Severity, ruleByID[f.RuleID].Title
		if isTestPath(c.path) {
			what += " (test fixture)"
		} else if sevRank[sev] >= sevRank[SevMedium] {
			sev = maxSev(sev, SevHigh)
		}
		h := newFinding("ENV-GIT-HISTORY", filepath.Join(repo, c.path), line, f.Key, f.Evidence,
			fmt.Sprintf("%s added in commit %s (%s, %s)", what, short, c.author, c.date))
		h.Severity, h.secret, h.vfp = sev, true, f.vfp
		k := f.vfp + "|" + c.path
		if old, ok := hits[k]; ok {
			s.findings[old.idx] = h
			continue
		}
		hits[k] = histHit{len(s.findings), c.path}
		s.findings = append(s.findings, h)
	}
}
