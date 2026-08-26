//go:build unix

// Shared unix credential-exposure checks (Linux + macOS).
package cred

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rayk0l/corvus/internal/core"
)

const moduleName = "credential_scanner"

var sshKeys = []string{"id_rsa", "id_ed25519", "id_ecdsa", "identity"}

var secretFiles = []string{
	".aws/credentials", ".netrc", ".env",
}

func homeJoin(elem ...string) string {
	h := os.Getenv("HOME")
	if h == "" {
		return ""
	}
	return filepath.Join(append([]string{h}, elem...)...)
}

func finding(risk core.RiskLevel, title, desc, mitre string, conf int, det map[string]any) core.Finding {
	f := core.NewFinding(moduleName, risk, title, desc)
	f.Confidence = conf
	f.MitreID = mitre
	f.Details = det
	return f
}

// collectCommonUnixFindings runs the four shared checks.
func collectCommonUnixFindings() []core.Finding {
	findings := make([]core.Finding, 0)

	// Check 1: SSH private keys readable by group/others (T1552.004).
	for _, k := range sshKeys {
		p := homeJoin(".ssh", k)
		if p == "" {
			break
		}
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if fi.Mode().IsRegular() && fi.Mode().Perm()&0o077 != 0 {
			findings = append(findings, finding(core.RiskMedium,
				fmt.Sprintf("SSH private key with loose permissions: %s", k),
				fmt.Sprintf("%s is readable by group/others (mode %04o).", p, fi.Mode().Perm()),
				"T1552.004", 85,
				map[string]any{"path": p, "mode": fmt.Sprintf("%04o", fi.Mode().Perm())}))
		}
	}

	// Check 2: well-known secret files (T1552.001).
	for _, rel := range secretFiles {
		p := homeJoin(rel)
		if p == "" {
			break
		}
		if _, err := os.Stat(p); err == nil {
			findings = append(findings, finding(core.RiskMedium,
				fmt.Sprintf("Credential file present: %s", rel),
				fmt.Sprintf("%s exists; contents were NOT read.", p),
				"T1552.001", 80, map[string]any{"path": p}))
		}
	}

	// Check 3: docker config with registry auth blobs.
	if p := homeJoin(".docker", "config.json"); p != "" {
		if data, err := os.ReadFile(p); err == nil && len(data) < 1024*1024 {
			if dockerAuthRe.MatchString(string(data)) {
				findings = append(findings, finding(core.RiskMedium,
					"Docker registry credentials stored in config.json",
					fmt.Sprintf("%s carries base64 registry auth blobs.", p),
					"T1552.001", 75, map[string]any{"path": p}))
			}
		}
	}

	// Check 4: shell history secret patterns.
	for _, hist := range []string{".bash_history", ".zsh_history"} {
		p := homeJoin(hist)
		if p == "" {
			break
		}
		data, err := os.ReadFile(p)
		if err != nil || len(data) > 4*1024*1024 {
			continue
		}
		total := 0
		sample := ""
		for _, line := range strings.Split(string(data), "\n") {
			if reason := historySecretHits(line); reason != "" {
				total++
				if total == 1 {
					sample = reason
				}
			}
		}
		if total > 0 {
			findings = append(findings, finding(core.RiskMedium,
				fmt.Sprintf("Secrets in shell history: %s", hist),
				fmt.Sprintf("%d matching line(s); first pattern: %s. Values were NOT extracted.", total, sample),
				"T1552.001", 70, map[string]any{"file": p, "hits": total}))
		}
	}
	return findings
}
