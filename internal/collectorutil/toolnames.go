package collectorutil

import (
	"regexp"

	"github.com/rayk0l/corvus/internal/core"
)

// ToolHit describes one suspicious execution-tool name match.
type ToolHit struct {
	Desc    string
	Risk    core.RiskLevel
	MitreID string
}

// real table (kept flat for readability)
var suspiciousTools = []struct {
	prefix string // regex anchored at start
	hit    ToolHit
}{
	{"^mimikatz", ToolHit{"Mimikatz credential dumper", core.RiskCritical, "T1003.001"}},
	{"^beacon", ToolHit{"Cobalt Strike Beacon", core.RiskCritical, "T1071.001"}},
	{"^cobaltstrike", ToolHit{"Cobalt Strike", core.RiskCritical, "T1071.001"}},
	{"^psexec", ToolHit{"PsExec remote execution", core.RiskHigh, "T1569.002"}},
	{"^psexesvc", ToolHit{"PsExec service component", core.RiskHigh, "T1569.002"}},
	{"^wmiexec", ToolHit{"WMI remote execution", core.RiskHigh, "T1047"}},
	{"^smbexec", ToolHit{"SMB remote execution", core.RiskHigh, "T1021.002"}},
	{"^crackmapexec", ToolHit{"CrackMapExec attack tool", core.RiskCritical, "T1021.002"}},
	{"^sharphound|^bloodhound", ToolHit{"BloodHound/SharpHound collector", core.RiskHigh, "T1087"}},
	{"^printspoofer", ToolHit{"PrintSpoofer privilege escalation", core.RiskCritical, "T1068"}},
	{"^juicypotato|^sweetpotato|^godpotato|^roguepotato", ToolHit{"Potato-family privilege escalation", core.RiskCritical, "T1068"}},
	{"^nmap", ToolHit{"Nmap network scanner", core.RiskMedium, "T1046"}},
	{"^masscan", ToolHit{"Masscan port scanner", core.RiskMedium, "T1046"}},
	{"^seatbelt", ToolHit{"Seatbelt enumeration tool", core.RiskHigh, "T1082"}},
	{"^winpeas", ToolHit{"WinPEAS privilege escalation scanner", core.RiskHigh, "T1082"}},
	{"^powerup", ToolHit{"PowerUp priv esc tool", core.RiskHigh, "T1082"}},
	{"^chisel", ToolHit{"Chisel tunnel proxy", core.RiskHigh, "T1572"}},
	{"^ligolo", ToolHit{"Ligolo tunnel proxy", core.RiskHigh, "T1572"}},
	{"^ngrok", ToolHit{"Ngrok reverse tunnel", core.RiskMedium, "T1572"}},
	{"^hashcat", ToolHit{"Hashcat password cracker", core.RiskHigh, "T1110.002"}},
	{"^responder", ToolHit{"Responder LLMNR poisoner", core.RiskCritical, "T1557.001"}},
	{"^inveigh", ToolHit{"Inveigh LLMNR/NBNS poisoner", core.RiskCritical, "T1557.001"}},
	{"^impacket", ToolHit{"Impacket attack suite", core.RiskCritical, "T1021.002"}},
	{"^certify", ToolHit{"Certify AD CS abuse tool", core.RiskHigh, "T1649"}},
	{"^kerbrute", ToolHit{"Kerbrute Kerberos brute force", core.RiskHigh, "T1110"}},
	{"^adrecon", ToolHit{"ADRecon AD recon", core.RiskHigh, "T1087.002"}},
	{"^sharpsploit", ToolHit{"SharpSploit attack library", core.RiskCritical, "T1059"}},
	{"^(rev|reverse).*shell", ToolHit{"Reverse shell tool", core.RiskCritical, "T1059"}},
	{"^(nc|ncat|netcat)(\\.exe)?\\b|^(nc|ncat|netcat)[0-9]", ToolHit{"Netcat utility/backdoor", core.RiskHigh, "T1059"}},
	{"^(bind|back).*shell", ToolHit{"Bind/back shell tool", core.RiskCritical, "T1059"}},
}

var compiled = func() []struct {
	re  *regexp.Regexp
	hit ToolHit
} {
	out := make([]struct {
		re  *regexp.Regexp
		hit ToolHit
	}, 0, len(suspiciousTools))
	for _, t := range suspiciousTools {
		out = append(out, struct {
			re  *regexp.Regexp
			hit ToolHit
		}{regexp.MustCompile(`(?i)` + t.prefix), t.hit})
	}
	return out
}()

// MatchSuspiciousTool checks an executable/base name against the shared
// attack-tool table. Returns zero ToolHit when clean.
func MatchSuspiciousTool(name string) (ToolHit, bool) {
	for _, t := range compiled {
		if t.re.MatchString(name) {
			return t.hit, true
		}
	}
	return ToolHit{}, false
}

// ROT13 decodes UserAssist key names.
func ROT13(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + (c-'A'+13)%26
		default:
			b[i] = c
		}
	}
	return string(b)
}
