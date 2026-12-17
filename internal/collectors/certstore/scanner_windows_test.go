//go:build windows

package certstore

import (
	"testing"

	"github.com/rayk0l/corvus/internal/core"
)

func TestCertDetailsCarryThumbprintLocator(t *testing.T) {
	details := certDetails(storeCert{subject: "CN=Test", thumbprint: "A9993E364706816ABA3E25717850C26C9CD0D89D"}, "Root")
	if details[core.LocatorThumbprint] != "A9993E364706816ABA3E25717850C26C9CD0D89D" || details["store"] != "Root" {
		t.Fatalf("details = %+v", details)
	}
	if _, present := certDetails(storeCert{subject: "CN=Test"}, "Root")[core.LocatorThumbprint]; present {
		t.Fatal("an unreadable certificate encoding must not produce an empty thumbprint")
	}
}

func TestEnumeratedRootStoreCertificatesHaveThumbprints(t *testing.T) {
	certs := enumStore("Root")
	if len(certs) == 0 {
		t.Skip("Root store not readable in this environment")
	}
	for _, c := range certs {
		if len(c.thumbprint) != 40 {
			t.Fatalf("%q thumbprint = %q", c.subject, c.thumbprint)
		}
	}
}
