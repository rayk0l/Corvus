package filescan

import "time"

type yaraLoadStatus struct {
	BuildAvailable     bool
	Enabled            bool
	ExecutableSource   string
	ExecutableVersion  string
	ExecutableSHA256   string
	SourceFilesLoaded  int
	RulesLoaded        int
	LoadFailures       int
	FailureReason      string
	ProcessInvocations int
	ExitCodes          map[string]int
	Stderr             string
	Duration           time.Duration
}
