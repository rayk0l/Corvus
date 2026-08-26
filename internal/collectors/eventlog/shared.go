package eventlog

// Shared across platforms; per-OS implementations reference these.
const (
	moduleName   = "eventlog_scanner"
	maxEvents    = 2000
	timeWindowMS = 7 * 24 * 60 * 60 * 1000 // 7 days
)
