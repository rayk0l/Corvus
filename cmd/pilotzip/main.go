// Command pilotzip writes a sorted, timestamp-pinned Windows pilot archive.
package main

import (
	"archive/zip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func writeArchive(root, output string, epoch int64) (err error) {
	root, err = filepath.Abs(root)
	if err != nil {
		return err
	}
	var paths []string
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink in release tree")
		}
		if path != root {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(paths, func(i, j int) bool { return filepath.ToSlash(paths[i]) < filepath.ToSlash(paths[j]) })
	file, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		file.Close()
		if err != nil {
			os.Remove(output)
		}
	}()
	archive := zip.NewWriter(file)
	stamp := time.Unix(epoch, 0).UTC()
	prefix := filepath.Base(root) + "/"
	add := func(name string, mode os.FileMode, path string) error {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: stamp}
		header.SetMode(mode)
		if mode.IsDir() {
			header.Method = zip.Store
		}
		writer, createErr := archive.CreateHeader(header)
		if createErr != nil {
			return createErr
		}
		if mode.IsDir() {
			return nil
		}
		source, openErr := os.Open(path)
		if openErr != nil {
			return openErr
		}
		defer source.Close()
		_, copyErr := io.Copy(writer, source)
		return copyErr
	}
	if err = add(prefix, os.ModeDir|0o755, ""); err != nil {
		archive.Close()
		return err
	}
	for _, path := range paths {
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			archive.Close()
			return relErr
		}
		info, statErr := os.Lstat(path)
		if statErr != nil {
			archive.Close()
			return statErr
		}
		name := prefix + filepath.ToSlash(rel)
		mode := os.FileMode(0o644)
		if info.IsDir() {
			name += "/"
			mode = os.ModeDir | 0o755
		}
		if strings.EqualFold(filepath.Ext(path), ".exe") {
			mode = 0o755
		}
		if err = add(name, mode, path); err != nil {
			archive.Close()
			return err
		}
	}
	if err = archive.Close(); err != nil {
		return err
	}
	return file.Sync()
}

func main() {
	root := flag.String("dir", "", "release tree")
	output := flag.String("out", "", "new archive path")
	epoch := flag.String("epoch", "", "commit timestamp in Unix seconds")
	flag.Parse()
	if *root == "" || *output == "" || *epoch == "" {
		fmt.Fprintln(os.Stderr, "pilotzip: -dir, -out, and -epoch are required")
		os.Exit(2)
	}
	seconds, err := strconv.ParseInt(*epoch, 10, 64)
	if err == nil && seconds < 0 {
		err = errors.New("negative epoch")
	}
	if err == nil {
		err = writeArchive(*root, *output, seconds)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pilotzip:", err)
		os.Exit(1)
	}
}
