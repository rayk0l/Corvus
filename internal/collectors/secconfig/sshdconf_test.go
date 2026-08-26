package secconfig

import "testing"

func TestParseSSHDConfig(t *testing.T) {
	text := `
# Port 22
PermitRootLogin yes
PasswordAuthentication no
PermitEmptyPasswords yes
Include /etc/ssh/sshd_config.d/*.conf
`
	p := ParseSSHDConfig(text)
	if !p.PermitRootLoginYes {
		t.Error("PermitRootLoginYes = false")
	}
	if p.PasswordAuthYes {
		t.Error("PasswordAuthYes = true")
	}
	if !p.EmptyPasswords {
		t.Error("EmptyPasswords = false")
	}
}

func TestParseSSHDConfigLaterWins(t *testing.T) {
	p := ParseSSHDConfig("PasswordAuthentication yes\nPasswordAuthentication no\n")
	if p.PasswordAuthYes {
		t.Error("last-match-wins violated")
	}
	p = ParseSSHDConfig("passwordauthentication YES\n")
	if !p.PasswordAuthYes {
		t.Error("case-insensitive match failed")
	}
}
