package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ====================================================================
//  GIT CONTEXT
// ====================================================================

type gitState struct {
	inRepo, tracked, ignored, known bool
}

func gitRoot(path string) string {
	d, _ := filepath.Abs(filepath.Dir(path))
	for {
		if st, err := os.Stat(filepath.Join(d, ".git")); err == nil && (st.IsDir() || st.Mode().IsRegular()) {
			return d
		}
		p := filepath.Dir(d)
		if p == d {
			return ""
		}
		d = p
	}
}

var useGit = true

// gitStatusOf asks git whether path is tracked / ignored. Without a git
// binary it falls back to a simple .gitignore glob check (tracked unknown).
func gitStatusOf(path string) gitState {
	root := gitRoot(path)
	if root == "" || !useGit {
		return gitState{}
	}
	abs, _ := filepath.Abs(path)
	st := gitState{inRepo: true}
	if bin, err := exec.LookPath("git"); err == nil {
		dir, base := filepath.Dir(abs), filepath.Base(abs)
		st.tracked = exec.Command(bin, "-C", dir, "ls-files", "--error-unmatch", "--", base).Run() == nil
		st.ignored = exec.Command(bin, "-C", dir, "check-ignore", "-q", "--", base).Run() == nil
		st.known = true
		return st
	}
	data, err := os.ReadFile(filepath.Join(root, ".gitignore"))
	if err != nil {
		return st
	}
	base := filepath.Base(abs)
	for _, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ln), "/"))
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "!") {
			continue
		}
		if ok, _ := filepath.Match(strings.TrimSuffix(ln, "/"), base); ok {
			st.ignored = true
		}
	}
	return st
}
