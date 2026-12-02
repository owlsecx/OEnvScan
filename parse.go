package main

import (
	"path/filepath"
	"regexp"
	"strings"
)

// ====================================================================
//  PARSING
// ====================================================================

// fileKind selects the line grammar for a file.
type fileKind int

const (
	kindGeneric fileKind = iota
	kindEnv              // dotenv: export, quotes, multi-line values
	kindNetrc            // machine … login … password …
	kindPgpass           // host:port:db:user:password
	kindRaw              // source code etc.: every line, comments included, no key/value
)

type kvLine struct {
	line     int
	key, val string
	raw      string
	hasKV    bool
}

var (
	reExport = regexp.MustCompile(`^(?:export|set|setenv)\s+`)
	reDefine = regexp.MustCompile(`(?i)define\(\s*['"]([A-Za-z0-9_]+)['"]\s*,\s*['"]([^'"]*)['"]`)
	reKeyTok = regexp.MustCompile(`^[^\s=:]+$`)
)

// splitKV recognises KEY=VAL, KEY = VAL, KEY: VAL (YAML) and "KEY": "VAL" (JSON).
func splitKV(s string) (string, string, bool) {
	eq := strings.IndexByte(s, '=')
	colon := -1
	for i := 0; i < len(s); i++ {
		if s[i] == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			colon = i
			break
		}
	}
	idx := eq
	if colon >= 0 && (eq < 0 || colon < eq) {
		idx = colon
	}
	if idx <= 0 {
		return "", "", false
	}
	k := strings.TrimSpace(s[:idx])
	k = strings.Trim(k, `"'`)
	if !reKeyTok.MatchString(k) && !(eq == idx && !strings.ContainsAny(k, " \t")) {
		return "", "", false
	}
	return k, strings.TrimSpace(s[idx+1:]), true
}

// cleanValue strips quotes, trailing JSON commas and inline comments.
func cleanValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if q := v[0]; q == '"' || q == '\'' || q == '`' {
		for i := 1; i < len(v); i++ {
			if v[i] == '\\' && q == '"' {
				i++
				continue
			}
			if v[i] == q {
				return v[1:i]
			}
		}
		return strings.TrimRight(v[1:], ",")
	}
	if j := strings.Index(v, " #"); j >= 0 {
		v = v[:j]
	}
	v = strings.TrimSpace(v)
	return strings.TrimSpace(strings.TrimSuffix(v, ","))
}

func parseLines(data []byte, kind fileKind) []kvLine {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	var out []kvLine
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		ln := strings.TrimSpace(raw)
		if kind == kindRaw {
			if ln != "" {
				out = append(out, kvLine{line: i + 1, raw: raw})
			}
			continue
		}
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") || strings.HasPrefix(ln, "//") {
			continue
		}
		e := kvLine{line: i + 1, raw: raw}
		switch kind {
		case kindNetrc:
			f := strings.Fields(ln)
			for j := 0; j+1 < len(f); j++ {
				if f[j] == "password" || f[j] == "passwd" {
					e.key, e.val, e.hasKV = "password", f[j+1], true
				}
			}
			out = append(out, e)
			continue
		case kindPgpass:
			if f := strings.Split(ln, ":"); len(f) == 5 {
				e.key, e.val, e.hasKV = "PGPASSWORD("+f[0]+"/"+f[3]+")", f[4], true
			}
			out = append(out, e)
			continue
		}
		if m := reDefine.FindStringSubmatch(ln); m != nil {
			e.key, e.val, e.hasKV = m[1], m[2], true
			out = append(out, e)
			continue
		}
		s := strings.TrimPrefix(ln, "- ")
		s = reExport.ReplaceAllString(s, "")
		if k, v, ok := splitKV(s); ok {
			// dotenv allows a quoted value to span lines (PEM keys)
			if kind == kindEnv && v != "" && (v[0] == '"' || v[0] == '\'') && strings.Count(v, v[:1]) == 1 {
				q := v[:1]
				for i+1 < len(lines) {
					i++
					v += "\n" + lines[i]
					e.raw += "\n" + lines[i]
					if strings.Contains(lines[i], q) {
						break
					}
				}
			}
			e.key, e.val, e.hasKV = k, cleanValue(v), true
		}
		out = append(out, e)
	}
	return out
}

// ====================================================================
//  FILE CLASSIFICATION
// ====================================================================

func isTemplate(path string) bool {
	b := strings.ToLower(filepath.Base(path))
	for _, w := range []string{"example", "sample", "template", ".dist", "defaults", ".tmpl", ".tpl"} {
		if strings.Contains(b, w) {
			return true
		}
	}
	return false
}

func kindOf(path string) fileKind {
	b := strings.ToLower(filepath.Base(path))
	switch {
	case b == ".netrc" || b == "_netrc":
		return kindNetrc
	case b == ".pgpass":
		return kindPgpass
	case b == ".env" || strings.HasPrefix(b, ".env.") || strings.HasSuffix(b, ".env") ||
		b == ".envrc" || b == ".flaskenv":
		return kindEnv
	}
	return kindGeneric
}

// isTargetFile picks env / credential / config files during a tree walk.
func isTargetFile(path string) bool {
	b := strings.ToLower(filepath.Base(path))
	dir := strings.ToLower(filepath.Base(filepath.Dir(path)))
	switch b {
	case ".envrc", ".flaskenv", ".npmrc", ".yarnrc", ".yarnrc.yml", ".pypirc", ".netrc", "_netrc",
		".git-credentials", ".dockercfg", ".s3cfg", ".pgpass", ".my.cnf", "wp-config.php",
		"local_settings.py", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
		"config.env", ".boto":
		return true
	}
	if b == ".env" || strings.HasPrefix(b, ".env.") || strings.HasSuffix(b, ".env") {
		return true
	}
	if strings.HasSuffix(b, ".tfvars") || strings.HasSuffix(b, ".tfvars.json") {
		return true
	}
	if (dir == ".aws" && (b == "credentials" || b == "config")) || (dir == ".docker" && b == "config.json") {
		return true
	}
	if strings.HasPrefix(b, "application") && (strings.HasSuffix(b, ".properties") ||
		strings.HasSuffix(b, ".yml") || strings.HasSuffix(b, ".yaml")) {
		return true
	}
	if strings.HasPrefix(b, "appsettings") && strings.HasSuffix(b, ".json") {
		return true
	}
	if strings.HasPrefix(b, "secrets.") || strings.HasPrefix(b, "credentials.") {
		// config formats only — secrets.py / credentials.go are source code
		switch strings.ToLower(filepath.Ext(b)) {
		case ".json", ".yml", ".yaml", ".env", ".ini", ".toml", ".conf", ".cfg", ".properties", ".txt":
			return true
		}
	}
	return false
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, ".tox": true, ".cache": true, "dist": true, "build": true,
	"target": true, ".terraform": true, ".next": true, ".idea": true,
}
