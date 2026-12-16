package core

import (
	"slices"
	"testing"
)

func TestFullProfileScopeRemainsExplicitAndIncludesFileScanner(t *testing.T) {
	want := []string{
		"amcache_scanner", "attack_vector_scanner", "browser_scanner",
		"certificate_store_scanner", "credential_scanner", "dns_scanner",
		"eventlog_scanner", "file_scanner", "hosts_scanner", "memory_scanner",
		"network_scanner", "persistence_scanner", "port_scanner", "prefetch_scanner",
		"process_scanner", "ps_history_scanner", "scheduled_task_scanner",
		"security_config_scanner", "service_scanner", "usb_scanner",
	}
	got := ProfileFull.Modules()
	if !slices.Equal(got, want) {
		t.Fatalf("full modules = %v, want %v", got, want)
	}
	if slices.Contains(got, "vulnerability_scanner") {
		t.Fatal("deferred vulnerability scanner entered full scope")
	}
}
