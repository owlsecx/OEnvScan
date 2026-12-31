package main

import (
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ====================================================================
//  TOKEN / ENTROPY CHECK
// ====================================================================

type tokenVerdict struct {
	length   int
	entropy  float64
	charset  int
	bits     float64
	matches  []string
	weak     bool
	verdict  string
	severity string
}

func assessToken(v string) tokenVerdict {
	t := tokenVerdict{length: utf8.RuneCountInString(v), entropy: shannon(v)}
	var lower, upper, digit, sym bool
	for _, r := range v {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			sym = true
		}
	}
	for _, c := range []struct {
		on bool
		n  int
	}{{lower, 26}, {upper, 26}, {digit, 10}, {sym, 33}} {
		if c.on {
			t.charset += c.n
		}
	}
	if t.charset > 0 {
		// the smaller of the brute-force bound and the observed entropy
		t.bits = math.Min(float64(t.length)*math.Log2(float64(t.charset)), t.entropy*float64(t.length))
	}
	for _, sg := range signatures {
		if sg.re.MatchString(v) && !(sg.id == "ENV-OPENAI-KEY" && strings.HasPrefix(v, "sk-ant-")) {
			t.matches = append(t.matches, ruleByID[sg.id].Title)
		}
	}
	t.weak = isWeak(v)
	switch {
	case t.weak:
		t.verdict, t.severity = "Well-known default — trivially guessable", SevHigh
	case len(t.matches) > 0:
		t.verdict, t.severity = "Matches a provider token format: "+strings.Join(t.matches, ", "), SevHigh
	case t.bits >= 128:
		t.verdict, t.severity = "Strong random secret (≥128 bits)", SevInfo
	case t.bits >= 80:
		t.verdict, t.severity = "Reasonable strength (80–128 bits)", SevLow
	case t.bits >= 50:
		t.verdict, t.severity = "Weak for a signing/API key (<80 bits)", SevMedium
	default:
		t.verdict, t.severity = "Guessable (<50 bits)", SevHigh
	}
	return t
}

func entropyBar(bits float64) string {
	n := int(math.Min(bits/128*30, 30))
	c := R
	switch {
	case bits >= 128:
		c = GRN
	case bits >= 80:
		c = CY
	case bits >= 50:
		c = YLW
	}
	return col(strings.Repeat("█", n), c) + col(strings.Repeat("░", 30-n), DIM)
}

// ====================================================================
//  BASELINE / IGNORE
// ====================================================================

// relPath makes a path relative to the working directory when it lies below
// it, so fingerprints match between `OEnvScan .` and `OEnvScan $PWD`.
func relPath(p string) string {
	if !filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	if wd, err := os.Getwd(); err == nil {
		if r, err := filepath.Rel(wd, p); err == nil && !strings.HasPrefix(r, "..") {
			return r
		}
	}
	return p
}

var rePidLabel = regexp.MustCompile(`^pid \d+ `)

// findingFP: rule + path + key + value hash. No line number, so edits above
// a finding do not invalidate a baseline; pids are dropped for /proc scans.
func findingFP(f Finding) string {
	file := filepath.ToSlash(rePidLabel.ReplaceAllString(relPath(f.File), ""))
	v := f.vfp
	if v == "" {
		v = f.Evidence
	}
	return fingerprint(f.RuleID + "\x00" + file + "\x00" + f.Key + "\x00" + v)
}
