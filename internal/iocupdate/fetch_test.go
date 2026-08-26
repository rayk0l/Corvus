package iocupdate

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Feed response bodies are hard-capped so a runaway mirror cannot OOM
// the updater (review fix).
func TestFetchBodyCapRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("A", 200)))
	}))
	defer srv.Close()

	fetch := fetchWithCap(5*time.Second, 100)
	if _, err := fetch(srv.URL); err == nil {
		t.Fatal("response above cap must be rejected")
	} else if !strings.Contains(err.Error(), "cap") {
		t.Errorf("error should mention the cap, got: %v", err)
	}
}

func TestFetchBodyCapAcceptsNormalResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("A", 50)))
	}))
	defer srv.Close()

	fetch := fetchWithCap(5*time.Second, 100)
	got, err := fetch(srv.URL)
	if err != nil {
		t.Fatalf("response within cap must succeed: %v", err)
	}
	if len(got) != 50 {
		t.Errorf("body len = %d, want 50", len(got))
	}
}
