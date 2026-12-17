package core

import "strings"

// Source locators let a responder return from a finding to the exact source
// it was observed in: a file, a hash, a registry key, a certificate, a log
// record, or a process instance. A locator is a pointer to the observation;
// it is not an interpretation and carries no severity or confidence.
//
// Locator Details keys. Collectors put these under Finding.Details; values
// must be non-empty strings (or a non-empty []string for LocatorPaths).
const (
	LocatorPath        = "path"         // filesystem path of the observed file
	LocatorPaths       = "paths"        // every path sharing one observed hash
	LocatorSHA256      = "sha256"       // SHA-256 of the observed file content
	LocatorRegistryKey = "registry_key" // full registry key path
	LocatorThumbprint  = "thumbprint"   // certificate SHA-1 thumbprint
	LocatorSourceLog   = "source_log"   // log file path or log query that holds the records
)

var locatorDetailKeys = []string{
	LocatorPath, LocatorPaths, LocatorSHA256, LocatorRegistryKey, LocatorThumbprint, LocatorSourceLog,
}

// HasSourceLocator reports whether the finding names at least one source it
// can be traced back to. Top-level identifiers (raw observation id, executable
// path, process id) count as locators alongside the Details keys above.
func (f Finding) HasSourceLocator() bool {
	if strings.TrimSpace(f.RawObservationID) != "" ||
		strings.TrimSpace(f.ExecutablePath) != "" ||
		f.ProcessID != nil {
		return true
	}
	for _, key := range locatorDetailKeys {
		switch value := f.Details[key].(type) {
		case string:
			if strings.TrimSpace(value) != "" {
				return true
			}
		case []string:
			for _, item := range value {
				if strings.TrimSpace(item) != "" {
					return true
				}
			}
		}
	}
	return false
}
