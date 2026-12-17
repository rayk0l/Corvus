package pathguard

import (
	"errors"
	"testing"
)

func TestLexicalRejectsNetworkDeviceAndRelativePaths(t *testing.T) {
	for _, tc := range []struct {
		path string
		want string
	}{
		{`\\attacker\share\x.exe`, ReasonNetworkPath},
		{`//attacker/share/x.exe`, ReasonNetworkPath},
		{`\\attacker@SSL\DavWWWRoot\x.exe`, ReasonNetworkPath},
		{`\\attacker@8080\share\x.exe`, ReasonNetworkPath},
		{`\\127.0.0.1\c$\Windows\x.exe`, ReasonNetworkPath},
		{`\\?\UNC\attacker\share\x.exe`, ReasonNetworkPath},
		{`\\?\unc\attacker\share\x.exe`, ReasonNetworkPath},
		{`\\.\UNC\attacker\share\x.exe`, ReasonNetworkPath},
		{`\??\UNC\attacker\share\x.exe`, ReasonNetworkPath},
		{`  \\attacker\share\x.exe`, ReasonNetworkPath},
		{`\\.\pipe\x`, ReasonDevicePath},
		{`\\.\PhysicalDrive0`, ReasonDevicePath},
		{`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\x.exe`, ReasonDevicePath},
		{`\\?\GLOBALROOT\Device\Mup\attacker\share\x.exe`, ReasonDevicePath},
		{`\Device\Mup\attacker\share\x.exe`, ReasonRelativePath},
		{`\Windows\System32\cmd.exe`, ReasonRelativePath},
		{`C:Windows\x.exe`, ReasonRelativePath},
		{`updater.exe`, ReasonRelativePath},
		{`%windir%\System32\x.exe`, ReasonRelativePath},
		{``, ReasonRelativePath},
	} {
		if got := Lexical(tc.path); got != tc.want {
			t.Errorf("Lexical(%q)=%q; want %q", tc.path, got, tc.want)
		}
	}
}

func TestLexicalAcceptsLocalDrivePaths(t *testing.T) {
	for _, path := range []string{
		`C:\Windows\System32\svchost.exe`,
		`c:\program files\vendor\agent.exe`,
		`D:\Tools\x.exe`,
		`C:/Windows/System32/svchost.exe`,
		`\\?\C:\Windows\System32\svchost.exe`,
		`\\.\C:\Windows\System32\svchost.exe`,
		`\??\C:\Windows\System32\drivers\x.sys`,
		`C:\Users\host\share\x.exe`,
	} {
		if got := Lexical(path); got != "" {
			t.Errorf("Lexical(%q)=%q; want accepted", path, got)
		}
	}
}

func TestReasonAndRemote(t *testing.T) {
	err := error(&Error{Path: `\\h\s`, Reason: ReasonNetworkPath})
	if !errors.Is(err, ErrNotAccessed) || Reason(err) != ReasonNetworkPath {
		t.Fatalf("guard error must wrap ErrNotAccessed and carry its reason: %v", err)
	}
	if Reason(errors.New("other")) != "" {
		t.Fatal("unrelated error must have no reason")
	}
	if !Remote(ReasonNetworkPath) || !Remote(ReasonNetworkDrive) || !Remote(ReasonDevicePath) || !Remote(ReasonUnverified) {
		t.Fatal("network, drive, device and unverified reasons are remote-relevant")
	}
	if Remote(ReasonRelativePath) || Remote("") {
		t.Fatal("relative and empty reasons are not remote")
	}
}
