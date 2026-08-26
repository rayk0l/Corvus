package service

import (
	"encoding/xml"
	"regexp"
	"strings"
)

// LaunchdJob holds audit-relevant fields of a launchd property list.
type LaunchdJob struct {
	Label       string
	Program     string
	ProgramArgs []string
	RunAtLoad   bool
}

type xNode struct {
	XMLName xml.Name
	Content string  `xml:",chardata"`
	Kids    []xNode `xml:",any"`
}

func nodeText(n xNode) string {
	s := strings.TrimSpace(n.Content)
	for _, k := range n.Kids {
		s += nodeText(k)
	}
	return s
}

// walkDict pairs <key> children with the sibling value node that follows.
func walkDict(n xNode, fn func(key string, val xNode)) {
	for i := 0; i < len(n.Kids); i++ {
		if n.Kids[i].XMLName.Local == "key" && i+1 < len(n.Kids) {
			fn(strings.TrimSpace(nodeText(n.Kids[i])), n.Kids[i+1])
			i++
		} else if n.Kids[i].XMLName.Local == "dict" {
			walkDict(n.Kids[i], fn)
		}
	}
}

// ParseLaunchdPlist handles XML plists; binary plists (bplist00 magic)
// return a zero job (documented wave-1 limitation).
func ParseLaunchdPlist(content string) LaunchdJob {
	j := LaunchdJob{}
	if strings.HasPrefix(strings.TrimSpace(content), "bplist00") {
		return j
	}
	var root xNode
	if err := xml.Unmarshal([]byte(content), &root); err != nil {
		return j
	}
	var visit func(n xNode)
	visit = func(n xNode) {
		if n.XMLName.Local == "dict" {
			walkDict(n, func(key string, val xNode) {
				switch key {
				case "Label":
					j.Label = nodeText(val)
				case "Program":
					j.Program = nodeText(val)
				case "RunAtLoad":
					j.RunAtLoad = strings.EqualFold(strings.TrimSpace(nodeText(val)), "true") || val.XMLName.Local == "true"
				case "ProgramArguments":
					for _, s := range val.Kids {
						if s.XMLName.Local == "string" {
							j.ProgramArgs = append(j.ProgramArgs, nodeText(s))
						}
					}
				}
			})
		}
		for _, k := range n.Kids {
			visit(k)
		}
	}
	visit(root)
	return j
}

var launchdBins = []struct {
	re   *regexp.Regexp
	desc string
}{
	{regexp.MustCompile(`(?i)^(/usr/bin/|/bin/)?(bash|sh|zsh)$`), "shell interpreter"},
	{regexp.MustCompile(`(?i)\bosascript\b`), "AppleScript execution"},
	{regexp.MustCompile(`(?i)\bpython[0-9.]*\s+-c\b`), "python -c execution"},
	{regexp.MustCompile(`(?i)\b(curl|wget)\b[^|]*\|\s*(ba)?sh\b`), "download piped to shell"},
	{regexp.MustCompile(`(?i)\b(nc|ncat)\b.*\s-e\b`), "netcat backconnect"},
}

// suspiciousLaunchReason inspects the joined command line.
func suspiciousLaunchReason(args []string) string {
	if len(args) > 0 && args[0] != "" {
		first := strings.ToLower(args[0])
		for _, p := range launchdBins[:2] {
			if p.re.MatchString(first) {
				return p.desc
			}
		}
	}
	joined := strings.Join(args, " ")
	for _, p := range launchdBins[2:] {
		if p.re.MatchString(joined) {
			return p.desc
		}
	}
	return ""
}
