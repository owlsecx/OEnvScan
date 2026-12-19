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

// gitCommand runs git against the repository being scanned without letting
// that repository's own configuration execute anything. A scanned tree may
// come from an untrusted source, and settings such as core.fsmonitor,
// diff.<driver>.textconv or diff.external name programs that git would run.
// The system and global config files are skipped as well, and the ext
// transport (which runs a command given in a remote URL) is disabled.
func gitCommand(bin string, args ...string) *exec.Cmd {
	safe := []string{"-c", "core.fsmonitor=false", "-c", "protocol.ext.allow=never"}
	cmd := exec.Command(bin, append(safe, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0")
	return cmd
}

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
		st.tracked = gitCommand(bin, "-C", dir, "ls-files", "--error-unmatch", "--", base).Run() == nil
		st.ignored = gitCommand(bin, "-C", dir, "check-ignore", "-q", "--", base).Run() == nil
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
