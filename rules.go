package main

import (
	"regexp"
)

// ruleInfo documents every rule ID (catalog view + SARIF rules + fix text).
type ruleInfo struct {
	ID, Sev, Title, Fix string
}

var ruleCatalog = []ruleInfo{
	{"ENV-PRIVATE-KEY", SevCritical, "Private key material", "Move the key to a secrets manager / key file with 0600 perms and rotate it."},
	{"ENV-AWS-KEY", SevHigh, "AWS access key ID", "Deactivate the key in IAM, rotate, and prefer roles / SSO credentials."},
	{"ENV-AWS-SECRET", SevHigh, "AWS secret access key", "Rotate the IAM key pair; never store long-lived AWS keys in env files."},
	{"ENV-GITHUB-TOKEN", SevHigh, "GitHub token", "Revoke at github.com/settings/tokens and use fine-grained, short-lived tokens."},
	{"ENV-GITLAB-TOKEN", SevHigh, "GitLab personal access token", "Revoke the PAT and scope replacements narrowly."},
	{"ENV-SLACK-TOKEN", SevHigh, "Slack token", "Revoke the token in the Slack app config."},
	{"ENV-SLACK-WEBHOOK", SevMedium, "Slack incoming webhook", "Regenerate the webhook URL; anyone holding it can post to the channel."},
	{"ENV-DISCORD-WEBHOOK", SevMedium, "Discord webhook", "Delete and recreate the webhook."},
	{"ENV-STRIPE-LIVE", SevCritical, "Stripe live secret key", "Roll the key in the Stripe dashboard immediately; use restricted keys."},
	{"ENV-STRIPE-TEST", SevLow, "Stripe test key", "Test keys cannot move money but still expose test data; keep out of VCS."},
	{"ENV-GOOGLE-KEY", SevHigh, "Google API key", "Restrict the key (API + referrer/IP) or regenerate it."},
	{"ENV-ANTHROPIC-KEY", SevHigh, "Anthropic API key", "Revoke the key in the Anthropic console and issue a new one."},
	{"ENV-OPENAI-KEY", SevHigh, "OpenAI API key", "Revoke the key in the OpenAI dashboard and issue a project-scoped one."},
	{"ENV-SENDGRID-KEY", SevHigh, "SendGrid API key", "Delete the key in SendGrid and create one with minimal scopes."},
	{"ENV-NPM-TOKEN", SevHigh, "npm access token", "Revoke with `npm token revoke` and use granular automation tokens."},
	{"ENV-PYPI-TOKEN", SevHigh, "PyPI upload token", "Revoke in PyPI account settings; prefer trusted publishing."},
	{"ENV-HF-TOKEN", SevMedium, "Hugging Face token", "Invalidate the token in Hugging Face settings."},
	{"ENV-DO-TOKEN", SevHigh, "DigitalOcean token", "Revoke the token in the DigitalOcean control panel."},
	{"ENV-SHOPIFY-TOKEN", SevHigh, "Shopify access token", "Rotate the app credentials."},
	{"ENV-TELEGRAM-TOKEN", SevMedium, "Telegram bot token", "Revoke via @BotFather (/revoke)."},
	{"ENV-TWILIO-KEY", SevMedium, "Twilio API key", "Delete the API key in the Twilio console."},
	{"ENV-MAILGUN-KEY", SevMedium, "Mailgun API key", "Rotate the Mailgun key."},
	{"ENV-AZURE-STORAGE", SevHigh, "Azure storage account key", "Rotate the storage account key; prefer SAS tokens or managed identity."},
	{"ENV-URL-CREDS", SevHigh, "Credentials embedded in a URL", "Split user/password into separate secrets injected at runtime."},
	{"ENV-JWT", SevMedium, "JSON Web Token", "Tokens grant access until they expire; do not persist them in config."},
	{"ENV-HARDCODED", SevMedium, "Hardcoded secret value", "Inject from a secrets manager / CI secret store; keep the file out of VCS."},
	{"ENV-LOW-ENTROPY", SevMedium, "Guessable secret value", "Replace with a random value (e.g. `openssl rand -base64 32`)."},
	{"ENV-SHORT", SevMedium, "Very short secret", "Use at least 16 random characters (32+ for signing keys)."},
	{"ENV-WEAK", SevHigh, "Weak / default secret", "Replace the default with a strong random value."},
	{"ENV-WEAK-LIST", SevLow, "Default-credential list", "Looks like a wordlist / vendor-default table; if any entry is a live account, change it."},
	{"ENV-EXAMPLE-SECRET", SevHigh, "Real-looking secret in a template file", "Template files are committed — replace with a placeholder and rotate the value."},
	{"ENV-PLACEHOLDER", SevInfo, "Placeholder / example credential", "Fine for templates; make sure production overrides it."},
	{"ENV-EMPTY", SevInfo, "Empty secret value", "Make sure the value is injected at runtime."},
	{"ENV-REUSE", SevMedium, "Same secret reused under different keys", "Use a distinct secret per purpose so one leak does not cascade."},
	{"ENV-DUP-KEY", SevLow, "Duplicate key", "Later definitions silently override earlier ones; keep one."},
	{"ENV-DEBUG", SevMedium, "Debug mode enabled", "Disable debug in production (stack traces, debug consoles, verbose errors)."},
	{"ENV-TLS-OFF", SevHigh, "TLS certificate verification disabled", "Re-enable verification; trust a private CA bundle instead of turning checks off."},
	{"ENV-CORS", SevMedium, "Wildcard CORS origin", "List explicit trusted origins."},
	{"ENV-HOSTS", SevMedium, "Wildcard allowed hosts", "List the real host names (Host-header attacks, cache poisoning)."},
	{"ENV-COOKIE", SevMedium, "Insecure session cookie flag", "Set Secure / HttpOnly on session cookies."},
	{"ENV-DB-SSL-OFF", SevLow, "Database connection without TLS", "Use sslmode=require / verify-full for remote databases."},
	{"ENV-PERM-WORLD", SevHigh, "Secrets file is world-readable", "chmod 600 the file."},
	{"ENV-PERM-GROUP", SevMedium, "Secrets file is group-readable", "chmod 600 (or 640 with a dedicated group)."},
	{"ENV-GIT-TRACKED", SevCritical, "Secrets file is committed to git", "git rm --cached the file, add it to .gitignore, and ROTATE every secret — history keeps them."},
	{"ENV-GIT-UNIGNORED", SevMedium, "Secrets file is not git-ignored", "Add the file to .gitignore before someone commits it."},
	{"ENV-DRIFT-MISSING", SevLow, "Key in template but missing from .env", "Add the key (or remove it from the template)."},
	{"ENV-DRIFT-UNDOC", SevLow, "Key in .env but not documented in template", "Add a placeholder for it to the template."},
	{"ENV-ENTROPY", SevMedium, "High-entropy value under a non-secret key", "If this is a credential, move it to a secrets manager; otherwise add its fingerprint to .oenvscanignore."},
	{"ENV-GIT-HISTORY", SevHigh, "Secret in git history", "Rotate the secret first, then purge it with git filter-repo / BFG and force-push — every existing clone still has it."},
}

var ruleByID = func() map[string]ruleInfo {
	m := map[string]ruleInfo{}
	for _, r := range ruleCatalog {
		m[r.ID] = r
	}
	return m
}()

// ====================================================================
//  SIGNATURES
// ====================================================================

type signature struct {
	id string
	re *regexp.Regexp
}

var signatures = []signature{
	{"ENV-PRIVATE-KEY", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`)},
	{"ENV-AWS-KEY", regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`)},
	{"ENV-GITHUB-TOKEN", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b`)},
	{"ENV-GITLAB-TOKEN", regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}`)},
	{"ENV-SLACK-TOKEN", regexp.MustCompile(`\bxox[abposr]-[0-9A-Za-z\-]{10,}`)},
	{"ENV-SLACK-WEBHOOK", regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+`)},
	{"ENV-DISCORD-WEBHOOK", regexp.MustCompile(`https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+`)},
	{"ENV-STRIPE-LIVE", regexp.MustCompile(`\b[sr]k_live_[0-9A-Za-z]{20,}`)},
	{"ENV-STRIPE-TEST", regexp.MustCompile(`\b[sr]k_test_[0-9A-Za-z]{20,}`)},
	{"ENV-GOOGLE-KEY", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}`)},
	{"ENV-ANTHROPIC-KEY", regexp.MustCompile(`\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}`)},
	{"ENV-OPENAI-KEY", regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}`)},
	{"ENV-SENDGRID-KEY", regexp.MustCompile(`\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}`)},
	{"ENV-NPM-TOKEN", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"ENV-PYPI-TOKEN", regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}`)},
	{"ENV-HF-TOKEN", regexp.MustCompile(`\bhf_[A-Za-z0-9]{34,}\b`)},
	{"ENV-DO-TOKEN", regexp.MustCompile(`\bdo[pro]_v1_[a-f0-9]{64}\b`)},
	{"ENV-SHOPIFY-TOKEN", regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b`)},
	{"ENV-TELEGRAM-TOKEN", regexp.MustCompile(`\b\d{8,10}:AA[0-9A-Za-z_\-]{33}\b`)},
	{"ENV-TWILIO-KEY", regexp.MustCompile(`\bSK[0-9a-f]{32}\b`)},
	{"ENV-MAILGUN-KEY", regexp.MustCompile(`\bkey-[0-9a-f]{32}\b`)},
	{"ENV-AZURE-STORAGE", regexp.MustCompile(`AccountKey=[A-Za-z0-9+/=]{60,}`)},
	{"ENV-URL-CREDS", regexp.MustCompile(`\b[a-zA-Z][a-zA-Z0-9+.\-]{1,15}://[^\s:/@'"]+:[^\s@/'"]+@[^\s/'"]+`)},
	{"ENV-JWT", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`)},
}

func hasRule(fs []Finding, id string) (Finding, bool) {
	for _, f := range fs {
		if f.RuleID == id {
			return f, true
		}
	}
	return Finding{}, false
}
