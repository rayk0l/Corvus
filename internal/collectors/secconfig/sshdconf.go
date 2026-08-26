package secconfig

import "strings"

// SSHDPosture records the audited OpenSSH exposure flags.
type SSHDPosture struct {
	PermitRootLoginYes bool
	PasswordAuthYes    bool
	EmptyPasswords     bool
}

// ParseSSHDConfig applies simplified last-match-wins semantics over
// keyword/value lines; comments stripped.
func ParseSSHDConfig(text string) SSHDPosture {
	p := SSHDPosture{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		val := strings.ToLower(fields[1])
		switch key {
		case "permitrootlogin":
			p.PermitRootLoginYes = val == "yes"
		case "passwordauthentication":
			p.PasswordAuthYes = val == "yes"
		case "permitemptypasswords":
			p.EmptyPasswords = val == "yes"
		}
	}
	return p
}
