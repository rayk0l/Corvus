//go:build unix

package main

import "os"

func privilegeLevel() string {
	if os.Geteuid() == 0 {
		return "root"
	}
	return "standard"
}
