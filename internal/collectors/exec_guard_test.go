// Package collectors_test holds repository-wide guards for collector code.
package collectors_test

import (
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// windowsExecAllowlist names Windows collector files that may still import
// os/exec directly, with the reason each one is safe.
var windowsExecAllowlist = map[string]string{
	// Runs the YARA sidecar by an absolute path that resolveYARAExecutable
	// pins to an expected SHA-256 before execution.
	"filescan/yara_windows.go": "hash-pinned sidecar",
}

// TestWindowsCollectorsUseSystemCommand keeps every Windows collector on
// collectorutil.SystemCommand, which derives System32 tools from the kernel's
// SystemRoot instead of a PATH search. A bare exec.Command("powershell") in an
// elevated scanner would run whatever a compromised host placed first in PATH.
func TestWindowsCollectorsUseSystemCommand(t *testing.T) {
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH = "windows", "amd64"
	ctx.BuildTags = append(ctx.BuildTags, "yara")

	checked := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		dir, name := filepath.Split(path)
		if match, err := ctx.MatchFile(filepath.Clean(dir), name); err != nil || !match {
			return err
		}
		checked++
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range file.Imports {
			pkg, _ := strconv.Unquote(imp.Path.Value)
			if pkg != "os/exec" {
				continue
			}
			if _, ok := windowsExecAllowlist[filepath.ToSlash(path)]; ok {
				continue
			}
			t.Errorf("%s imports os/exec; use collectorutil.SystemCommand for System32 tools", filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked == 0 {
		t.Fatal("no Windows collector files were checked")
	}
}
