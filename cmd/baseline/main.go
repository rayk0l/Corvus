// Command baseline creates a sanitized aggregate from private schema 3.1 reports.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/rayk0l/corvus/internal/baseline"
)

func main() {
	manifestPath := flag.String("manifest", "", "path to local baseline manifest")
	outputPath := flag.String("out", "", "path for sanitized aggregate JSON")
	flag.Parse()
	if *manifestPath == "" || *outputPath == "" {
		fmt.Fprintln(os.Stderr, "usage: baseline -manifest <local-manifest.json> -out <aggregate.json>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*manifestPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read manifest: %v\n", err)
		os.Exit(1)
	}
	var manifest baseline.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		fmt.Fprintf(os.Stderr, "decode manifest: %v\n", err)
		os.Exit(1)
	}
	aggregate, err := baseline.Build(manifest)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aggregate baseline: %v\n", err)
		os.Exit(1)
	}
	if err := baseline.WriteJSON(*outputPath, aggregate); err != nil {
		fmt.Fprintf(os.Stderr, "write aggregate: %v\n", err)
		os.Exit(1)
	}
}
