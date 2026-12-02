package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// rePEMBody: a PEM header followed by base64 key material (raw or JSON-escaped
// newlines). A bare header is usually a regex / detector string in code.
var rePEMBody = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:\s|\\n|\\r)*(?:Proc-Type|Version:|Comment:|[A-Za-z0-9+/=]{16,})`)

var reURLCreds = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.\-]*://)([^:/@]+):([^@/]+)@(.*)$`)

// ====================================================================
//  VALUE / KEY CLASSIFICATION
// ====================================================================

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var f [256]float64
	for i := 0; i < len(s); i++ {
		f[s[i]]++
	}
	e, n := 0.0, float64(len(s))
	for _, c := range f {
		if c > 0 {
			p := c / n
			e -= p * math.Log2(p)
		}
	}
	return e
}

// keyTokens upper-cases a key and splits it on separators and camelCase
// boundaries: "apiKey" → [API KEY], "//registry/:_authToken" → [REGISTRY AUTH TOKEN].
func keyTokens(k string) []string {
	var b strings.Builder
	rs := []rune(k)
	for i, r := range rs {
		if i > 0 && unicode.IsUpper(r) && unicode.IsLower(rs[i-1]) {
			b.WriteByte('_')
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(unicode.ToUpper(r))
		} else {
			b.WriteByte('_')
		}
	}
	var out []string
	for _, t := range strings.Split(b.String(), "_") {
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

var secretWords = map[string]bool{
	"SECRET": true, "SECRETS": true, "PASSWORD": true, "PASSWD": true, "PASS": true, "PWD": true,
	"TOKEN": true, "TOKENS": true, "APIKEY": true, "CREDENTIAL": true, "CREDENTIALS": true,
	"SALT": true, "DSN": true, "PASSPHRASE": true, "AUTHTOKEN": true, "PRIVATEKEY": true,
	"SECRETKEY": true, "ACCESSKEY": true,
}

// keyPairs are two-token phrases that name a secret ("API KEY", "SIGNING KEY").
var keyPairs = map[string]bool{
	"API KEY": true, "ACCESS KEY": true, "PRIVATE KEY": true, "SIGNING KEY": true, "ENCRYPTION KEY": true,
	"MASTER KEY": true, "SECRET KEY": true, "AUTH KEY": true, "APP KEY": true, "LICENSE KEY": true,
	"ACCOUNT KEY": true, "CLIENT KEY": true, "SESSION KEY": true, "JWT KEY": true,
}

// nonSecretSuffix: a final token that turns a secret-ish key into metadata
// (PASSWORD_MIN_LENGTH, TOKEN_EXPIRY, SECRET_FILE, API_KEY_HEADER …).
var nonSecretSuffix = map[string]bool{
	"URL": true, "URI": true, "FILE": true, "PATH": true, "DIR": true, "LENGTH": true, "LEN": true,
	"MIN": true, "MAX": true, "TTL": true, "EXPIRY": true, "EXPIRES": true, "EXPIRATION": true,
	"LIFETIME": true, "TIMEOUT": true, "ENABLED": true, "ENABLE": true, "DISABLED": true,
	"HEADER": true, "NAME": true, "TYPE": true, "ALGORITHM": true, "ALG": true, "ENDPOINT": true,
	"HOST": true, "PORT": true, "USER": true, "USERNAME": true, "POLICY": true, "ROTATION": true,
	"FIELD": true, "PARAM": true, "PREFIX": true, "MODE": true, "VERSION": true, "METHOD": true,
	"COUNT": true, "SIZE": true, "LOCATION": true, "ID": true, "REGION": true, "PROVIDER": true,
	"ISSUER": true, "AUDIENCE": true, "SCOPE": true, "SCOPES": true, "RESET": true, "REQUIRED": true,
	"COMPLEXITY": true, "HASHER": true, "HASHERS": true, "BACKEND": true, "CLASS": true, "ATTEMPTS": true,
	"RETRIES": true, "DELAY": true, "INTERVAL": true, "EXPIRE": true, "AGE": true, "REFRESH": true,
}

// isSecretKey decides whether a key names a credential. Keys ending in KEY
// alone (CACHE_KEY, SORT_KEY) only count when the value itself looks random.
func isSecretKey(key, val string) bool {
	t := keyTokens(key)
	if len(t) == 0 {
		return false
	}
	if nonSecretSuffix[t[len(t)-1]] {
		return false
	}
	// PWD / OLDPWD are the shell's working directory; a path value is a
	// file reference (SECRET_FILE-style), not the secret itself.
	if len(t) == 1 && (t[0] == "PWD" || t[0] == "OLDPWD") {
		return false
	}
	if strings.HasPrefix(val, "/") || strings.HasPrefix(val, "~/") || strings.HasPrefix(val, "./") {
		return false
	}
	for i, tok := range t {
		if secretWords[tok] {
			return true
		}
		if i > 0 && keyPairs[t[i-1]+" "+tok] {
			return true
		}
	}
	last := t[len(t)-1]
	if last == "AUTH" && len(val) >= 12 {
		return true
	}
	if last == "KEY" && len(val) >= 20 && shannon(val) >= 3.5 {
		return true
	}
	return false
}

var reVarRef = regexp.MustCompile(`^(?:\$\{[^}]*\}|\$\([^)]*\)|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{.*\}\}|<%=.*%>|!(?:Ref|Sub|GetAtt)\b.*|\(\(.*\)\))$`)

// isStructural: the value opens a nested block (JSON [ { or YAML | >), not a secret.
func isStructural(v string) bool {
	switch strings.TrimSpace(v) {
	case "[", "{", "[]", "{}", "|", ">", "|-", ">-", "[{":
		return true
	}
	return false
}

// isVarRef: the value points elsewhere (${VAR}, $(cmd), {{tmpl}}) — not a secret.
func isVarRef(v string) bool { return reVarRef.MatchString(strings.TrimSpace(v)) }

var placeholderWords = []string{
	"your", "<", "xxx", "***", "replace", "example", "placeholder", "dummy", "todo", "fixme",
	"insert", "enter_", "enter-", "put_", "redacted", "...", "fake", "sample", "secret_here",
	"key_here", "here", "change_this", "set_me", "setme", "tbd", "n/a",
}

func isPlaceholder(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	switch l {
	case "none", "null", "nil", "undefined", "false", "true", "0", "-":
		return true
	}
	for _, w := range placeholderWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	// one repeated character: "aaaaaaaa", "00000000"
	if len(l) >= 4 && strings.Count(l, l[:1]) == len(l) {
		return true
	}
	return false
}

var weakVals = map[string]bool{
	"password": true, "passw0rd": true, "p@ssw0rd": true, "p@ssword": true, "123456": true,
	"12345678": true, "123456789": true, "1234": true, "0000": true, "admin": true,
	"administrator": true, "changeme": true, "change_me": true, "change-me": true, "secret": true,
	"test": true, "testing": true, "root": true, "toor": true, "password1": true, "password123": true,
	"qwerty": true, "letmein": true, "default": true, "guest": true, "welcome": true, "master": true,
	"pass": true, "demo": true, "user": true, "postgres": true, "mysql": true, "redis": true,
	"admin123": true, "secret123": true, "abc123": true, "mysecret": true, "supersecret": true,
}

func isWeak(v string) bool { return weakVals[strings.ToLower(strings.TrimSpace(v))] }

var reBoolNum = regexp.MustCompile(`(?i)^(?:true|false|yes|no|on|off|\d{1,6})$`)

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on", "y":
		return true
	}
	return false
}

func falsy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "false", "no", "off", "n", "none", "disable", "disabled":
		return true
	}
	return false
}

// tokenPlaceholder reports documentation keys (AKIAIOSFODNN7EXAMPLE) and
// obviously synthetic tokens.
func tokenPlaceholder(tok string) bool {
	l := strings.ToLower(tok)
	if strings.Contains(l, "example") || strings.Contains(l, "xxxxxxxx") ||
		strings.Contains(l, "00000000") || strings.Contains(l, "your") {
		return true
	}
	return len(tok) >= 20 && shannon(tok) < 2.5
}

// ====================================================================
//  MASKING
// ====================================================================

var showSecrets bool

func mask(s string) string {
	if showSecrets {
		return s
	}
	r := []rune(s)
	n := len(r)
	switch {
	case n == 0:
		return "(empty)"
	case n <= 6:
		return strings.Repeat("•", n)
	case n < 12:
		return string(r[:2]) + "…" + fmt.Sprintf(" (%d)", n)
	}
	return string(r[:4]) + "…" + string(r[n-2:]) + fmt.Sprintf(" (%d)", n)
}

// maskURL keeps scheme/user/host visible and hides only the password.
func maskURL(u string) string {
	m := reURLCreds.FindStringSubmatch(u)
	if m == nil || showSecrets {
		return u
	}
	return m[1] + m[2] + ":" + strings.Repeat("•", 6) + "@" + m[4]
}

func fingerprint(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

// collapseWordlist folds many weak defaults in one file (camera / router
// default-credential tables, test fixtures) into a single LOW finding.
func collapseWordlist(name string, fs []Finding) []Finding {
	n := 0
	for _, f := range fs {
		if f.RuleID == "ENV-WEAK" {
			n++
		}
	}
	if n < 5 {
		return fs
	}
	out := fs[:0:0]
	first := 0
	for _, f := range fs {
		switch f.RuleID {
		case "ENV-WEAK", "ENV-SHORT", "ENV-LOW-ENTROPY", "ENV-HARDCODED", "ENV-EMPTY", "ENV-PLACEHOLDER":
			if first == 0 || f.Line < first {
				first = f.Line
			}
			continue
		}
		if f.RuleID == "ENV-WEAK" {
			if first == 0 {
				first = f.Line
			}
			continue
		}
		out = append(out, f)
	}
	return append(out, newFinding("ENV-WEAK-LIST", name, first, "", fmt.Sprintf("%d weak values", n),
		"many well-known defaults in one file — reads like a wordlist, not live config"))
}

// classifySecret grades the value of a secret-named key.
func classifySecret(name string, line int, key, val string, template bool) (Finding, bool) {
	ent := shannon(val)
	n := utf8.RuneCountInString(val)
	stat := fmt.Sprintf("len=%d entropy=%.2f", n, ent)
	switch {
	case val == "":
		if template {
			return Finding{}, false
		}
		return newFinding("ENV-EMPTY", name, line, key, "", "secret key with a blank value"), true
	case isWeak(val):
		if template {
			return newFinding("ENV-PLACEHOLDER", name, line, key, mask(val), "default value in a template"), true
		}
		f := newFinding("ENV-WEAK", name, line, key, mask(val), "well-known default / dictionary value")
		f.secret = true
		return f, true
	case isPlaceholder(val):
		if template {
			return Finding{}, false
		}
		return newFinding("ENV-PLACEHOLDER", name, line, key, mask(val), "placeholder left in a live config"), true
	}
	if template {
		if n >= 12 && ent >= 3.0 {
			f := newFinding("ENV-EXAMPLE-SECRET", name, line, key, mask(val), stat)
			f.secret = true
			return f, true
		}
		return Finding{}, false
	}
	var f Finding
	switch {
	case n < 8:
		f = newFinding("ENV-SHORT", name, line, key, mask(val), stat)
	case ent < 3.0:
		f = newFinding("ENV-LOW-ENTROPY", name, line, key, mask(val), stat)
	default:
		f = newFinding("ENV-HARDCODED", name, line, key, mask(val), stat)
	}
	if t := keyTokens(key); len(t) > 0 && strings.Contains(strings.Join(t, "_"), "AWS") &&
		regexp.MustCompile(`^[A-Za-z0-9/+=]{40}$`).MatchString(val) {
		f = newFinding("ENV-AWS-SECRET", name, line, key, mask(val), stat)
	}
	f.secret = true
	return f, true
}

// ---- generic high-entropy detection ----

var (
	entropyOn  = true
	entropyMin = 4.0 // bits/char for mixed-case base62/64 values
	reTokChars = regexp.MustCompile(`^[A-Za-z0-9+/=_\-]+$`)
	reHexOnly  = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	reUUID     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// hashWords: keys naming a digest / revision / build id, whose random-looking
// values are public identifiers (GIT_COMMIT, IMAGE_SHA, LOCK_CHECKSUM …).
var hashWords = map[string]bool{
	"SHA": true, "SHA1": true, "SHA256": true, "SHA512": true, "MD5": true, "HASH": true, "COMMIT": true,
	"REV": true, "REVISION": true, "CHECKSUM": true, "DIGEST": true, "ETAG": true, "INTEGRITY": true,
	"BUILD": true, "FINGERPRINT": true, "VERSION": true, "IMAGE": true, "TAG": true, "REF": true,
	"SUM": true, "UUID": true, "GUID": true, "CID": true,
}

// entropyFinding flags random-looking values under keys that do not name a
// secret (BLOB=…, CONN=…) — credentials the key classifier cannot see.
func entropyFinding(name string, line int, key, val string, template bool) (Finding, bool) {
	v := strings.TrimSpace(val)
	if len(v) < 20 || len(v) > 512 || isVarRef(v) || isPlaceholder(v) || tokenPlaceholder(v) ||
		reUUID.MatchString(v) || !reTokChars.MatchString(v) || strings.HasPrefix(v, "/") ||
		strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../") || strings.HasPrefix(v, "~/") {
		return Finding{}, false // paths are file references, not values
	}
	t := keyTokens(key)
	if len(t) > 0 && nonSecretSuffix[t[len(t)-1]] {
		return Finding{}, false
	}
	for _, tok := range t {
		if hashWords[tok] {
			return Finding{}, false
		}
	}
	ent := shannon(v)
	stat := fmt.Sprintf("len=%d entropy=%.2f", len(v), ent)
	var f Finding
	if reHexOnly.MatchString(v) {
		if len(v) < 32 || ent < 3.5 {
			return Finding{}, false
		}
		f = newFinding("ENV-ENTROPY", name, line, key, mask(v), "hex "+stat)
		f.Severity = SevLow
	} else {
		var up, lo, dg int
		for _, r := range v {
			switch {
			case r >= 'A' && r <= 'Z':
				up++
			case r >= 'a' && r <= 'z':
				lo++
			case r >= '0' && r <= '9':
				dg++
			}
		}
		if up < 2 || lo < 2 || dg < 2 || ent < entropyMin {
			return Finding{}, false
		}
		f = newFinding("ENV-ENTROPY", name, line, key, mask(v), stat)
	}
	if template {
		f.Detail += " — in a template file"
	}
	f.secret, f.vfp = true, fingerprint(v)
	return f, true
}

var (
	reDebugKey   = regexp.MustCompile(`^(?:[A-Z0-9]+_)?DEBUG(?:_MODE)?$`)
	reTLSVerify  = regexp.MustCompile(`(?:SSL|TLS|CERT|HTTPS)[A-Z_]*(?:VERIFY|CHECK|VALIDAT)|VERIFY_(?:SSL|TLS|CERTS?|HTTPS)`)
	reTLSSkip    = regexp.MustCompile(`INSECURE|SKIP_(?:TLS_)?VERIFY|NO_VERIFY|SSL_NO_VERIFY|SKIP_SSL|DISABLE_SSL|DISABLE_TLS`)
	reDBSSLOff   = regexp.MustCompile(`(?i)sslmode=disable|[?&]ssl=false|usessl=false|tls=false`)
	reCookieFlag = regexp.MustCompile(`COOKIE_?(?:SECURE|HTTPONLY|HTTP_ONLY)|(?:SECURE|HTTPONLY)_COOKIE`)
)
