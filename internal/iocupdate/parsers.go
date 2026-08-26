package iocupdate

// Parsers extract IOC entry sets from raw feed text — port of legacy
// ioc_updater.py parser family. Pure functions; no I/O.

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/url"
	"regexp"
	"strings"
)

var ipv4Re = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)

// parsePlainLines: one entry per line, '#' = comment, lowercased.
func parsePlainLines(raw string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out[strings.ToLower(line)] = true
	}
	return out
}

// parseURLhausDomains extracts unique hostnames from URL lines,
// stripping ports and skipping raw IPv4 addresses.
func parseURLhausDomains(raw string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		u, err := url.Parse(line)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := strings.ToLower(strings.Trim(u.Hostname(), "."))
		if host == "" || ipv4Re.MatchString(host) {
			continue
		}
		out[host] = true
	}
	return out
}

var hostfileSkip = map[string]bool{
	"localhost": true, "localhost.localdomain": true, "broadcasthost": true,
	"local": true, "ip6-localhost": true, "ip6-loopback": true, "ip6-localnet": true,
}

// parseHostfile parses hosts-file exports ("127.0.0.1 domain") — the
// ThreatFox hostfile format.
func parseHostfile(raw string) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		domain := strings.ToLower(strings.Trim(fields[1], "."))
		if domain == "" || !strings.Contains(domain, ".") || hostfileSkip[domain] {
			continue
		}
		out[domain] = true
	}
	return out
}

// parseC2IntelCSV extracts the IP column from C2IntelFeeds CSV rows
// (header row skipped), keeping only entries shaped like IPv4.
func parseC2IntelCSV(raw string) map[string]bool {
	out := map[string]bool{}
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for i, line := range lines {
		if i == 0 { // header row
			continue
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ",", 2)
		if len(parts) == 0 {
			continue
		}
		ip := strings.TrimSpace(parts[0])
		if ipv4Re.MatchString(ip) {
			out[ip] = true
		}
	}
	return out
}

// parseTrustedRoots extracts one lowercase SHA-256 DER fingerprint per
// CERTIFICATE PEM block in a bundle (the Mozilla cacert.pem export
// format). Non-cert text, non-certificate blocks, and blocks whose DER
// fails x509.ParseCertificate are ignored; a corrupt or truncated block
// does not stop the scan — parsing resumes at the next certificate
// marker.
func parseTrustedRoots(raw string) map[string]bool {
	const beginCert = "-----BEGIN CERTIFICATE-----"
	out := map[string]bool{}
	rest := []byte(raw)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			next := bytes.Index(rest, []byte(beginCert))
			if next < 0 {
				break
			}
			rest = rest[next+len(beginCert):]
			continue
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			continue
		}
		sum := sha256.Sum256(block.Bytes)
		out[hex.EncodeToString(sum[:])] = true
	}
	return out
}
