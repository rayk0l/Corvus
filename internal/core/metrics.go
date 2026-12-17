package core

// CollectorMetrics carries collector-specific observability without forcing
// every collector to implement counters it cannot measure truthfully.
type CollectorMetrics struct {
	FileScan *FileScanMetrics `json:"file_scan,omitempty"`
}

// FileScanMetrics records the file scanner's measured scope and stage work.
// Stage durations are cumulative worker time and may exceed collector wall time.
type FileScanMetrics struct {
	DiscoveryCompleted bool `json:"discovery_completed"`
	AnalysisCompleted  bool `json:"analysis_completed"`
	FullDisk           bool `json:"full_disk"`
	RootsConfigured    int  `json:"roots_configured"`
	RootsAttempted     int  `json:"roots_attempted"`
	RootsUnavailable   int  `json:"roots_unavailable"`
	MaxDepth           int  `json:"max_depth"`

	FilesDiscovered          int `json:"files_discovered"`
	FilesConsidered          int `json:"files_considered"`
	FilesAnalysisAttempted   int `json:"files_analysis_attempted"`
	FilesAnalysisCompleted   int `json:"files_analysis_completed"`
	FilesOpened              int `json:"files_opened"`
	FilesHashed              int `json:"files_hashed"`
	FilesStringScanned       int `json:"files_string_scanned"`
	PEFilesAnalysisAttempted int `json:"pe_files_analysis_attempted"`
	FilesYARAScanned         int `json:"files_yara_scanned"`
	FilesSkipped             int `json:"files_skipped"`
	DirectoriesExcluded      int `json:"directories_excluded"`
	NativeMagicProbes        int `json:"native_magic_probes"`

	BytesHashed        int64 `json:"bytes_hashed"`
	BytesStringScanned int64 `json:"bytes_string_scanned"`
	BytesYARAScanned   int64 `json:"bytes_yara_scanned"`

	// Hash list entries that were read but cannot match: SHA-1 digests (the
	// scanner computes SHA-256 only) and malformed lines. A non-empty load
	// error means the list exists but was not read; zero loaded indicators
	// then reflect a content failure, not an empty list.
	HashIndicatorsRejectedSHA1    int    `json:"hash_indicators_rejected_sha1"`
	HashIndicatorsRejectedInvalid int    `json:"hash_indicators_rejected_invalid"`
	HashIndicatorsLoadError       string `json:"hash_indicators_load_error,omitempty"`

	HashIndicatorsLoaded   int            `json:"hash_indicators_loaded"`
	StringSignaturesLoaded int            `json:"string_signatures_loaded"`
	YARABuildAvailable     bool           `json:"yara_build_available"`
	YARAEnabled            bool           `json:"yara_enabled"`
	YARAExecutableSource   string         `json:"yara_executable_source,omitempty"`
	YARAExecutableVersion  string         `json:"yara_executable_version,omitempty"`
	YARAExecutableSHA256   string         `json:"yara_executable_sha256,omitempty"`
	YARASourceFilesLoaded  int            `json:"yara_source_files_loaded"`
	YARARulesLoaded        int            `json:"yara_rules_loaded"`
	YARALoadFailures       int            `json:"yara_load_failures"`
	YARAFailureReason      string         `json:"yara_failure_reason,omitempty"`
	YARAProcessInvocations int            `json:"yara_process_invocations"`
	YARAExitCodes          map[string]int `json:"yara_exit_codes,omitempty"`
	YARAStderr             string         `json:"yara_stderr,omitempty"`

	FileSkipReasons      map[string]int `json:"file_skip_reasons"`
	DirectorySkipReasons map[string]int `json:"directory_skip_reasons"`
	DirectoryReadErrors  map[string]int `json:"directory_read_errors,omitempty"`

	// AnalysisPanicPaths names files whose analysis panicked and was
	// recovered; the count is FileSkipReasons["analysis_panic"]. The list is
	// bounded, so it can be shorter than the count.
	AnalysisPanicPaths []string `json:"analysis_panic_paths,omitempty"`

	ContentLoadSeconds         float64 `json:"content_load_seconds"`
	DiscoverySeconds           float64 `json:"discovery_seconds"`
	AnalysisSeconds            float64 `json:"analysis_seconds"`
	HashCumulativeSeconds      float64 `json:"hash_cumulative_seconds"`
	SignatureCumulativeSeconds float64 `json:"signature_cumulative_seconds"`
	PECumulativeSeconds        float64 `json:"pe_cumulative_seconds"`
	YARACumulativeSeconds      float64 `json:"yara_cumulative_seconds"`
}
