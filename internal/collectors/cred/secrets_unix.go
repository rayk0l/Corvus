package cred

import "regexp"

var unixSecretPatterns = []struct {
	re   *regexp.Regexp
	desc string
}{
	{regexp.MustCompile(`(?i)AWS_SECRET_ACCESS_KEY\s*=\s*\S{8,}`), "AWS secret key in shell history"},
	{regexp.MustCompile(`(?i)(GITHUB_TOKEN|GH_TOKEN)\s*=\s*gh[pousr]_\S{10,}`), "GitHub token in shell history"},
	{regexp.MustCompile(`(?i)(PG?PASSWORD|MYSQL_PWD|DB_PASSWORD)\s*=\s*\S+`), "database password in shell history"},
	{regexp.MustCompile(`(?i)(STRIPE|SLACK|OPENAI|ANTHROPIC)_API_KEY\s*=\s*\S{8,}`), "API key in shell history"},
	{regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`), "embedded private key block"},
}

// dockerAuthRe tolerates optional whitespace after the key because
// `docker login` serializes config.json with MarshalIndent ("auth": "…"),
// while hand-minified files use "auth":"…".
var dockerAuthRe = regexp.MustCompile(`"auth"\s*:`)

func historySecretHits(line string) string {
	for _, p := range unixSecretPatterns {
		if p.re.MatchString(line) {
			return p.desc
		}
	}
	return ""
}
