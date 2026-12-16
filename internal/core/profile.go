package core

import (
	"fmt"
	"sort"
	"strings"
)

type Profile string

const (
	ProfileFull     Profile = "full"
	ProfileStandard Profile = "standard"
	ProfileDeep     Profile = "deep"
)

var fullModules = []string{
	"dns_scanner", "hosts_scanner", "network_scanner", "port_scanner",
	"process_scanner", "persistence_scanner", "scheduled_task_scanner",
	"security_config_scanner", "service_scanner",
	"amcache_scanner", "attack_vector_scanner", "browser_scanner",
	"certificate_store_scanner", "credential_scanner", "eventlog_scanner",
	"file_scanner", "memory_scanner", "prefetch_scanner",
	"ps_history_scanner", "usb_scanner",
}

// vulnerability_scanner remains deferred until its version-aware matching
// engine is replaced.

func ParseProfile(v string) (Profile, error) {
	p := Profile(strings.ToLower(strings.TrimSpace(v)))
	switch p {
	case ProfileFull, ProfileStandard, ProfileDeep:
		return ProfileFull, nil
	default:
		return "", fmt.Errorf("profile %q is unavailable; use full (standard and deep are compatibility aliases)", v)
	}
}

func (p Profile) Modules() []string {
	out := append([]string{}, fullModules...)
	sort.Strings(out)
	return out
}

func (p Profile) ModuleSet() map[string]bool {
	out := make(map[string]bool)
	for _, name := range p.Modules() {
		out[name] = true
	}
	return out
}

// ModuleSupported reports whether the collector has an implementation for goos.
func ModuleSupported(name, goos string) bool {
	switch name {
	case "amcache_scanner", "dns_scanner", "prefetch_scanner", "scheduled_task_scanner":
		return goos == "windows"
	case "certificate_store_scanner":
		return goos == "windows" || unixPlatform(goos)
	case "credential_scanner", "eventlog_scanner", "persistence_scanner",
		"security_config_scanner", "service_scanner", "usb_scanner":
		return goos == "windows" || goos == "linux" || goos == "darwin"
	case "memory_scanner", "vulnerability_scanner":
		return goos == "windows" || goos == "linux"
	default:
		return true
	}
}

func unixPlatform(goos string) bool {
	switch goos {
	case "aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos",
		"ios", "linux", "netbsd", "openbsd", "solaris":
		return true
	default:
		return false
	}
}
