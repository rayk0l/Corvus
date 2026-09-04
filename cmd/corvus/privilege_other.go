//go:build !windows && !unix

package main

func privilegeLevel() string { return "unknown" }
