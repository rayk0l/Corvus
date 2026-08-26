package cred

import "testing"

func TestHistorySecretHits(t *testing.T) {
	hits := []string{
		"export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI",
		"GITHUB_TOKEN=ghp_16C7e42F292c6912E7710c838347Ae178B4a",
		"PGPASSWORD=hunter2 psql -h db",
		"export STRIPE_API_KEY=sk_live_51H8xYz",
	}
	for _, h := range hits {
		if historySecretHits(h) == "" {
			t.Errorf("not flagged: %q", h)
		}
	}
	benign := []string{"ls -la", "cd ~/projects", "git push origin main"}
	for _, b := range benign {
		if historySecretHits(b) != "" {
			t.Errorf("false positive: %q", b)
		}
	}
}

func TestDockerAuthRegex(t *testing.T) {
	spaced := `{ "auths": { "xxx": { "auth": "dGVzdA==" } } }`
	compact := `{"auths":{"xxx":{"auth":"dGVzdA=="}}}`
	for _, s := range []string{spaced, compact} {
		if !dockerAuthRe.MatchString(s) {
			t.Errorf("docker auth not detected: %q", s)
		}
	}
}
