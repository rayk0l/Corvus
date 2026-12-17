// Package pathguard decides whether an endpoint-derived path may be opened
// by a collector without leaving the local machine.
//
// Windows resolves UNC paths (\\host\share, \\?\UNC\..., \??\UNC\...,
// \\host@SSL\...), mapped network drives and reparse points that target them
// through the SMB or WebDAV redirectors. Opening such a path from an elevated
// responder session can authenticate to an attacker-chosen host with the
// responder's credentials and breaks the offline-collection guarantee. Paths
// read from task XML, service configuration or ProfileList are attacker
// controllable, so collectors must pass them through Check before any
// filesystem call (os.Stat, os.Open, CreateFile, WinVerifyTrust).
//
// The lexical rules are pure string checks: rejecting a path never touches
// the filesystem or the network.
package pathguard

import (
	"errors"
	"strings"
)

// Reasons are short, report-safe explanations. They state what Corvus did
// (did not access the path), not what the path means.
const (
	ReasonNetworkPath  = "network path, not accessed"
	ReasonNetworkDrive = "network drive, not accessed"
	ReasonDevicePath   = "device path, not accessed"
	ReasonRelativePath = "relative path, not accessed"
	ReasonUnverified   = "path or reparse target not verified as local, not accessed"
)

// ErrNotAccessed is wrapped by every *Error returned from Check.
var ErrNotAccessed = errors.New("path not accessed")

// Error records a rejected path and why it was not accessed.
type Error struct {
	Path   string
	Reason string
}

func (e *Error) Error() string { return e.Reason + ": " + e.Path }
func (e *Error) Unwrap() error { return ErrNotAccessed }

// Reason returns the rejection reason carried by err, or "".
func Reason(err error) string {
	var guardErr *Error
	if errors.As(err, &guardErr) {
		return guardErr.Reason
	}
	return ""
}

// Remote reports whether reason describes a path whose access could leave the
// endpoint or could not be verified as local. Relative paths are excluded:
// they are rejected because they are ambiguous, not because they are remote,
// and annotating every bare command name would add noise to findings.
func Remote(reason string) bool {
	switch reason {
	case ReasonNetworkPath, ReasonNetworkDrive, ReasonDevicePath, ReasonUnverified:
		return true
	}
	return false
}

// Lexical applies the Windows path rules without filesystem access. It
// returns "" only for an absolute drive-letter path, optionally behind the
// \\?\, \\.\ or \??\ namespace prefix. Every other form is rejected: UNC and
// WebDAV paths, device and volume-GUID paths, and drive-relative or rooted
// paths that would resolve against the current directory's drive.
func Lexical(path string) string {
	p := strings.ReplaceAll(strings.TrimSpace(path), "/", `\`)
	if p == "" {
		return ReasonRelativePath
	}
	if hasNamespacePrefix(p) {
		rest := p[4:]
		if hasPrefixFold(rest, `UNC\`) || strings.EqualFold(rest, "UNC") {
			return ReasonNetworkPath
		}
		if isDriveAbsolute(rest) {
			return ""
		}
		return ReasonDevicePath
	}
	if strings.HasPrefix(p, `\\`) {
		return ReasonNetworkPath
	}
	if isDriveAbsolute(p) {
		return ""
	}
	return ReasonRelativePath
}

func hasNamespacePrefix(p string) bool {
	return strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) || strings.HasPrefix(p, `\??\`)
}

// localForm strips a namespace prefix from a path Lexical accepted.
func localForm(path string) string {
	p := strings.ReplaceAll(strings.TrimSpace(path), "/", `\`)
	if hasNamespacePrefix(p) {
		return p[4:]
	}
	return p
}

func isDriveAbsolute(p string) bool {
	if len(p) < 3 || p[1] != ':' || p[2] != '\\' {
		return false
	}
	c := p[0] | 0x20
	return c >= 'a' && c <= 'z'
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}
