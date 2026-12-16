//go:build !windows

package main

import "os"

func enableConsoleColor(_ *os.File) bool { return false }
