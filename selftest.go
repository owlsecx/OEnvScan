package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ====================================================================
//  DEMO + SELF-TEST
// ====================================================================

// demo tokens are assembled at runtime so this source never contains a
// string that secret scanners (or GitHub push protection) would flag.
func demoFiles() map[string]string {
	gh := "ghp" + "_" + "Zq8" + strings.Repeat("Lm4Tv9Wx2", 4)
	stripe := "sk_" + "live_" + "51Hx" + strings.Repeat("Qp7Rt", 5)
	aws := "AKIA" + "Q3R7" + "W2LMN5XY4TZ6"
	jwtH := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	jwtP := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"svc-backup","role":"admin"}`))
	jwt := jwtH + "." + jwtP + ".c2lnbmF0dXJlLXBsYWNlaG9sZGVy"
	return map[string]string{
		".env": "# production settings\n" +
			"APP_ENV=production\nDEBUG=true\n" +
			"DATABASE_URL=postgres://app:Tr0ub4dor-77@db.internal:5432/app?sslmode=disable\n" +
			"export SECRET_KEY=\"9f3b6c1e8a2d4f70b5c9e1a3d7f20b4c\"  # signing key\n" +
			"ADMIN_PASSWORD=changeme\n" +
			"GITHUB_TOKEN=" + gh + "\n" +
			"STRIPE_SECRET=" + stripe + "\n" +
			"AWS_ACCESS_KEY_ID=" + aws + "\n" +
			"SESSION_TOKEN=" + jwt + "\n" +
			"BACKUP_SECRET=9f3b6c1e8a2d4f70b5c9e1a3d7f20b4c\n" +
			"NODE_TLS_REJECT_UNAUTHORIZED=0\n" +
			"CORS_ALLOWED_ORIGINS=*\n" +
			"PASSWORD_MIN_LENGTH=12\nTOKEN_EXPIRY=3600\n" +
			"REDIS_PASSWORD=${REDIS_PASSWORD}\n" +
			"DEBUG=false\n",
		".env.example": "APP_ENV=development\nDEBUG=false\n" +
			"DATABASE_URL=postgres://user:password@localhost:5432/app\n" +
			"SECRET_KEY=your-secret-key\nADMIN_PASSWORD=changeme\n" +
			"GITHUB_TOKEN=\nSTRIPE_SECRET=sk_test_xxx\nSENTRY_DSN=\n" +
			"MAILER_API_KEY=k3Vq9ZtR2mXp7LwB4nYc\n",
	}
}

func runDemo() (Report, []string, error) {
	dir, err := os.MkdirTemp("", "oenvscan-demo-")
	if err != nil {
		return Report{}, nil, err
	}
	defer os.RemoveAll(dir)
	for name, body := range demoFiles() {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			return Report{}, nil, err
		}
	}
	s := newScanner()
	if err := s.ScanTree(dir); err != nil {
		return Report{}, nil, err
	}
	rep := s.Finish("demo project (synthetic, temp dir)", SevInfo)
	for i := range rep.Findings {
		rep.Findings[i].File = strings.TrimPrefix(rep.Findings[i].File, dir+string(os.PathSeparator))
	}
	return rep, s.warns, nil
}

type selfCase struct {
	name, file, body string
	want             string // rule ID that must fire ("" = no findings ≥ LOW)
	sev              string // expected severity of that rule ("" = any)
	absent           string // rule ID that must NOT fire
}

func selfCases() []selfCase {
	gh := "ghp" + "_" + strings.Repeat("aB3dE5fG7h", 4)
	ant := "sk-" + "ant-api03-" + strings.Repeat("Ab1Cd2Ef3Gh4", 8)
	oai := "sk-" + "proj-" + strings.Repeat("Qw9Er8Ty7U", 5)
	return []selfCase{
		{"aws key id", ".env", "AWS_ACCESS_KEY_ID=AKIA" + "Q3R7W2LMN5XY4TZ6", "ENV-AWS-KEY", SevHigh, ""},
		{"aws doc example downgraded", ".env", "AWS_ACCESS_KEY_ID=AKIA" + "IOSFODNN7EXAMPLE", "ENV-AWS-KEY", SevInfo, ""},
		{"weak default", ".env", "ADMIN_PASSWORD=changeme", "ENV-WEAK", SevHigh, ""},
		{"length setting not a secret", ".env", "PASSWORD_MIN_LENGTH=8", "", "", "ENV-SHORT"},
		{"expiry not a secret", ".env", "TOKEN_EXPIRY=3600", "", "", "ENV-SHORT"},
		{"email verify not TLS", ".env", "EMAIL_VERIFY_REQUIRED=false", "", "", "ENV-TLS-OFF"},
		{"node tls off", ".env", "NODE_TLS_REJECT_UNAUTHORIZED=0", "ENV-TLS-OFF", SevHigh, ""},
		{"export + quotes + comment", ".env", `export DB_PASSWORD="Vx8#qL2!mZ7@pR4$" # prod`, "ENV-HARDCODED", SevMedium, ""},
		{"variable reference skipped", ".env", "API_KEY=${API_KEY}", "", "", "ENV-SHORT"},
		{"template real secret", ".env.example", "MAILER_API_KEY=k3Vq9ZtR2mXp7LwB4nYc", "ENV-EXAMPLE-SECRET", SevHigh, ""},
		{"template placeholder ok", ".env.example", "API_KEY=your-api-key\nSECRET=changeme", "", "", "ENV-WEAK"},
		{"url credentials", ".env", "DATABASE_URL=postgres://app:Tr0ub4dor77@db:5432/x", "ENV-URL-CREDS", SevHigh, ""},
		{"url placeholder password", ".env", "DATABASE_URL=postgres://app:${DB_PASS}@db/x", "ENV-URL-CREDS", SevInfo, ""},
		{"multiline private key", ".env", "TLS_KEY=\"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\"", "ENV-PRIVATE-KEY", SevCritical, ""},
		{"duplicate key", ".env", "PORT=1\nPORT=2", "ENV-DUP-KEY", SevLow, ""},
		{"debug on", ".env", "DEBUG=true", "ENV-DEBUG", SevMedium, ""},
		{"debug toolbar port", ".env", "DEBUG_TOOLBAR_PORT=1", "", "", "ENV-DEBUG"},
		{"git sha not secret", ".env", "GIT_COMMIT=3f9a1c7e5b2d4f6a8c0e1b3d5f7a9c2e4b6d8f0a", "", "", "ENV-HARDCODED"},
		{"cors wildcard", ".env", "CORS_ORIGINS=*", "ENV-CORS", SevMedium, ""},
		{"github token", ".env", "GH=" + gh, "ENV-GITHUB-TOKEN", SevHigh, ""},
		{"anthropic key", ".env", "KEY_A=" + ant, "ENV-ANTHROPIC-KEY", SevHigh, "ENV-OPENAI-KEY"},
		{"openai key", ".env", "KEY_B=" + oai, "ENV-OPENAI-KEY", SevHigh, ""},
		{"camelCase json secret", "appsettings.json", `  "clientSecret": "Zr8pQ2vX9mL4tK7wB1nC",`, "ENV-HARDCODED", SevMedium, ""},
		{"netrc password", ".netrc", "machine api.example.com login bob password Hn4!xQ9zLp2v", "ENV-HARDCODED", SevMedium, ""},
		{"wp-config define", "wp-config.php", "define( 'DB_PASSWORD', 'admin123' );", "ENV-WEAK", SevHigh, ""},
		{"short secret", ".env", "JWT_SECRET=abc1x", "ENV-SHORT", SevMedium, ""},
		{"low entropy secret", ".env", "SESSION_SECRET=aaaaabbbbbaaaaabbbbb1", "ENV-LOW-ENTROPY", SevMedium, ""},
		{"pem header without body", "detector.yml", `pattern: "-----BEGIN PRIVATE KEY-----"`, "ENV-PRIVATE-KEY", SevInfo, ""},
		{"json-escaped pem body", "sa.json", `"private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n",`, "ENV-PRIVATE-KEY", SevCritical, ""},
		{"default-credential wordlist", "creds.json", strings.Repeat("  \"username\": \"admin\",\n  \"password\": \"admin\",\n", 6), "ENV-WEAK-LIST", SevLow, "ENV-WEAK"},
		{"shell PWD is a path", ".env", "PWD=/home/user/project\nOLDPWD=/tmp", "", "", "ENV-HARDCODED"},
		{"db ssl disabled", ".env", "PGURL=postgres://db.internal/app?sslmode=disable", "ENV-DB-SSL-OFF", SevLow, ""},
		{"entropy: random blob, plain key", ".env", "SERVICE_BLOB=Qx7Lp2Vz9Kd4Rt8Wm3Ny6Hb", "ENV-ENTROPY", SevMedium, ""},
		{"entropy: long hex", "config.yml", "upstream: 9f3b6c1e8a2d4f70b5c9e1a3d7f20b4c", "ENV-ENTROPY", SevLow, ""},
		{"entropy: uuid ignored", ".env", "TENANT=3f2a9c1e-7b4d-4e8a-9c2f-1a3b5c7d9e0f", "", "", "ENV-ENTROPY"},
		{"entropy: image digest ignored", ".env", "IMAGE_DIGEST=Qx7Lp2Vz9Kd4Rt8Wm3Ny6Hb", "", "", "ENV-ENTROPY"},
		{"entropy: words ignored", ".env", "GREETING=HelloWorldFromTheApp", "", "", "ENV-ENTROPY"},
		{"inline oenvscan:ignore", ".env", "API_TOKEN=Zr8pQ2vX9mL4tK7wB1nC # oenvscan:ignore", "", "", "ENV-HARDCODED"},
	}
}

func runSelfTest() int {
	var rows [][]string
	fail, total := 0, 0
	check := func(name, expect, got string, ok bool) {
		total++
		res := col("PASS", GRN+B)
		if !ok {
			res = col("FAIL", R+B)
			fail++
		}
		rows = append(rows, []string{trunc(name, 30), trunc(expect, 26), trunc(got, 30), res})
	}
	for _, c := range selfCases() {
		s := newScanner()
		fs := s.scanContent(c.file, []byte(c.body), kindOf(c.file), isTemplate(c.file))
		var got []string
		for _, f := range fs {
			got = append(got, f.RuleID+"/"+f.Severity)
		}
		ok := true
		expect := "none"
		if c.want != "" {
			f, hit := hasRule(fs, c.want)
			ok = hit && (c.sev == "" || f.Severity == c.sev)
			expect = c.want + "/" + c.sev
		} else {
			for _, f := range fs {
				if sevRank[f.Severity] >= sevRank[SevLow] {
					ok = false
				}
			}
		}
		if c.absent != "" {
			if _, hit := hasRule(fs, c.absent); hit {
				ok = false
			}
		}
		g := strings.Join(got, ",")
		if g == "" {
			g = "none"
		}
		check(c.name, expect, g, ok)
	}

	// reuse across keys
	s := newScanner()
	s.findings = append(s.findings, s.scanContent(".env", []byte("A_SECRET=Kp9zW2xQ7vL4mN8r\nB_TOKEN=Kp9zW2xQ7vL4mN8r"), kindEnv, false)...)
	rep := s.Finish("t", SevInfo)
	_, hit := hasRule(rep.Findings, "ENV-REUSE")
	check("secret reuse across keys", "ENV-REUSE", fmt.Sprint(hit), hit)

	// drift + perms + git, on real temp files
	dir, err := os.MkdirTemp("", "oenvscan-test-")
	if err == nil {
		defer os.RemoveAll(dir)
		os.WriteFile(filepath.Join(dir, ".env"), []byte("A=1\nAPI_TOKEN=Zr8pQ2vX9mL4tK7wB1nC\n"), 0o644)
		os.WriteFile(filepath.Join(dir, ".env.example"), []byte("A=\nB=\n"), 0o644)
		s := newScanner()
		s.ScanTree(dir)
		_, m := hasRule(s.findings, "ENV-DRIFT-MISSING")
		_, u := hasRule(s.findings, "ENV-DRIFT-UNDOC")
		check("env/example drift", "MISSING+UNDOC", fmt.Sprint(m, u), m && u)
		_, pw := hasRule(s.findings, "ENV-PERM-WORLD")
		check("world-readable secrets file", "ENV-PERM-WORLD", fmt.Sprint(pw), pw)
		if bin, err := exec.LookPath("git"); err == nil {
			cmd := func(a ...string) error {
				c := exec.Command(bin, append([]string{"-C", dir}, a...)...)
				c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
				return c.Run()
			}
			if cmd("init", "-q") == nil {
				s := newScanner()
				s.ScanFile(filepath.Join(dir, ".env"))
				_, un := hasRule(s.findings, "ENV-GIT-UNIGNORED")
				check("git: not ignored", "ENV-GIT-UNIGNORED", fmt.Sprint(un), un)
				cmd("add", "-f", ".env")
				s = newScanner()
				s.ScanFile(filepath.Join(dir, ".env"))
				f, tr := hasRule(s.findings, "ENV-GIT-TRACKED")
				check("git: committed secrets", "ENV-GIT-TRACKED/CRITICAL", f.Severity, tr && f.Severity == SevCritical)
			}
		}
	}
	selfTestExtras(check)
	table([]string{"CASE", "EXPECT", "GOT", "RESULT"}, rows)
	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("self-test: %d/%d passed", total, total))
	} else {
		errMsg(fmt.Sprintf("self-test: %d/%d FAILED", fail, total))
	}
	return fail
}

// selfTestExtras covers the stateful features: ignore files, baselines,
// git history and --fix, each on a throw-away temp directory.
func selfTestExtras(check func(name, expect, got string, ok bool)) {
	dir, err := os.MkdirTemp("", "oenvscan-x-")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	envp := filepath.Join(dir, ".env")
	os.WriteFile(envp, []byte("DEBUG=true\nAPI_TOKEN=Zr8pQ2vX9mL4tK7wB1nC\nPORT=8080\n"), 0o644)
	scan := func(sp *suppressor) Report {
		s := newScanner()
		s.sup = sp
		s.ScanFile(envp)
		return s.Finish("t", SevInfo)
	}

	// ignore file: rule id + RULE:glob
	ig := filepath.Join(dir, "ign")
	os.WriteFile(ig, []byte("# accepted\nENV-DEBUG\nENV-PERM-WORLD:*.env\n"), 0o600)
	sp := &suppressor{}
	sp.loadIgnore(ig)
	r := scan(sp)
	_, d := hasRule(r.Findings, "ENV-DEBUG")
	_, h := hasRule(r.Findings, "ENV-HARDCODED")
	check("ignore file: rule + glob", "DEBUG hidden, secret kept", fmt.Sprint(!d, h, r.Suppressed), !d && h && r.Suppressed >= 1)

	// baseline: everything known is hidden; a new secret still shows
	base := filepath.Join(dir, "base.json")
	writeBaseline(scan(nil), base)
	os.WriteFile(envp, []byte("# moved down\nDEBUG=true\nAPI_TOKEN=Zr8pQ2vX9mL4tK7wB1nC\nPORT=8080\nDB_PASSWORD=Vx8qL2mZ7pR4tW9k\n"), 0o644)
	sp = &suppressor{}
	sp.loadBaseline(base)
	r = scan(sp)
	var ids []string
	for _, f := range r.Findings {
		ids = append(ids, f.RuleID+":"+f.Key)
	}
	ok := len(r.Findings) == 1 && r.Findings[0].Key == "DB_PASSWORD"
	check("baseline: only new finding", "DB_PASSWORD only", strings.Join(ids, ","), ok)

	// fix: chmod, template, .gitignore
	r = scan(nil)
	for _, a := range planFixes(r) {
		if a.do != nil {
			a.do()
		}
	}
	fi, _ := os.Stat(envp)
	tmpl, _ := os.ReadFile(filepath.Join(dir, ".env.example"))
	ok = fi.Mode().Perm() == 0o600 && strings.Contains(string(tmpl), "API_TOKEN=\n") &&
		strings.Contains(string(tmpl), "PORT=8080") && !strings.Contains(string(tmpl), "Zr8pQ2")
	check("fix: chmod 600 + template", "0600, secrets blanked", fmt.Sprintf("%04o", fi.Mode().Perm()), ok)

	bin, err := exec.LookPath("git")
	if err != nil {
		return
	}
	gdir := filepath.Join(dir, "repo")
	os.Mkdir(gdir, 0o755)
	git := func(a ...string) error {
		c := exec.Command(bin, append([]string{"-C", gdir}, a...)...)
		c.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t",
			"GIT_COMMITTER_EMAIL=t@t", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		return c.Run()
	}
	if git("init", "-q") != nil {
		return
	}
	gh := "ghp" + "_" + strings.Repeat("kT4mW8qZ2x", 4)
	os.WriteFile(filepath.Join(gdir, ".env"), []byte("APP=x\nGITHUB_TOKEN="+gh+"\n"), 0o600)
	os.WriteFile(filepath.Join(gdir, "main.go"), []byte("package main\n// token "+gh+"\n"), 0o644)
	git("add", "-A")
	git("commit", "-qm", "init")
	git("rm", "-q", ".env")
	os.WriteFile(filepath.Join(gdir, "main.go"), []byte("package main\n"), 0o644)
	git("add", "-A")
	git("commit", "-qm", "remove secrets")
	s := newScanner()
	n, err := s.ScanHistory(gdir)
	cnt, removed := 0, 0
	for _, f := range s.findings {
		if f.RuleID == "ENV-GIT-HISTORY" {
			cnt++
			if strings.Contains(f.Detail, "every clone") {
				removed++
			}
		}
	}
	check("git history: deleted secrets", "2 hits, both gone from HEAD", fmt.Sprintf("commits=%d hits=%d gone=%d", n, cnt, removed),
		err == nil && cnt == 2 && removed == 2)
}
