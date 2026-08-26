package memscan

import "testing"

const sampleMaps = `55d6a1b2e000-55d6a1b2f000 r--p 00000000 08:01 123   /usr/bin/sleep
55d6a1b2f000-55d6a1b30000 rw-p 00000000 00:00 0
7f3e2a100000-7f3e2a200000 rwxp 00000000 00:00 0
7f3e2a300000-7f3e2a400000 rwxp 00000000 08:01 456   /tmp/inject.so
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0
`

func TestParseProcMaps(t *testing.T) {
	rs := ParseProcMaps(sampleMaps)
	if len(rs) != 5 {
		t.Fatalf("got %d regions, want 5", len(rs))
	}
	if rs[2].Perms != "rwxp" || rs[2].Path != "" {
		t.Errorf("region 2 = %+v", rs[2])
	}
	if rs[3].Path != "/tmp/inject.so" {
		t.Errorf("region 3 path = %q", rs[3].Path)
	}
}

func TestAnonRWX(t *testing.T) {
	rwxAnon := ProcRegion{Perms: "rwxp"}
	rwxFile := ProcRegion{Perms: "rwxp", Path: "/tmp/x.so"}
	rwAnon := ProcRegion{Perms: "rw-p"}
	if !AnonRWX(rwxAnon) {
		t.Error("anon rwxp not flagged")
	}
	if AnonRWX(rwxFile) {
		t.Error("file-backed region flagged as anon")
	}
	if AnonRWX(rwAnon) {
		t.Error("non-exec region flagged")
	}
}
