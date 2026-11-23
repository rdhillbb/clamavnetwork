// Command fixtures generates deterministic safe upload-scan test fixtures
// into an output directory and prints the resulting Manifest as JSON.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"testapps/internal/fixtures"
)

const (
	defaultOutDir   = ".runtime/fixtures"
	exitCodeUsage   = 2
	exitCodeFailure = 1
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("fixtures", flag.ContinueOnError)
	outDir := fs.String("out", defaultOutDir, "target directory for generated fixture tree")
	jsonOut := fs.Bool("json", true, "print generated fixture manifest as JSON")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "fixtures: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}
	if strings.TrimSpace(*outDir) == "" {
		fmt.Fprintln(os.Stderr, "fixtures: --out directory must not be empty")
		return exitCodeUsage
	}

	manifest, err := fixtures.GenerateAll(*outDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fixtures: %v\n", err)
		return exitCodeFailure
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(manifest); err != nil {
			fmt.Fprintf(os.Stderr, "fixtures: encode manifest json: %v\n", err)
			return exitCodeFailure
		}
		return 0
	}

	if _, err := fmt.Printf("root=%s\nstaging=%s\neicar=%s\nmixed=%s\noutside=%s\n",
		manifest.RootDir,
		manifest.StagingRoot,
		manifest.EicarDOCX,
		manifest.MixedBatchDir,
		manifest.OutsideCleanFile,
	); err != nil {
		fmt.Fprintf(os.Stderr, "fixtures: write manifest summary: %v\n", err)
		return exitCodeFailure
	}
	return 0
}
