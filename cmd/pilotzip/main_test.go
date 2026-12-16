package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestArchiveIsDeterministicAndRefusesOverwrite(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pilot")
	if err := os.MkdirAll(filepath.Join(root, "sigpack"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "corvus.exe"), []byte("binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sigpack", "manifest.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(t.TempDir(), "first.zip")
	second := filepath.Join(t.TempDir(), "second.zip")
	if err := writeArchive(root, first, 1735689600); err != nil {
		t.Fatal(err)
	}
	if err := writeArchive(root, second, 1735689600); err != nil {
		t.Fatal(err)
	}
	a, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("archive bytes differ for identical inputs")
	}
	if err := writeArchive(root, first, 1735689600); err == nil {
		t.Fatal("archive overwritten")
	}
}
