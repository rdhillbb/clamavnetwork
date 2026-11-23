// Command scan-path submits a staged path or directory to POST /api/scan-path,
// prints the BatchResult JSON, and exits non-zero if any item is not CLEAN.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"testapps/internal/wire"
)

const (
	envGatewayURL      = "GATEWAY_URL"
	envGatewayAPIKey   = "GATEWAY_API_KEY"
	defaultTenant      = "default"
	defaultScanTimeout = 60 * time.Second
	exitCodeSuccess    = 0
	exitCodeFailure    = 1
	exitCodeUsage      = 2
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("scan-path", flag.ContinueOnError)
	baseURL := fs.String("url", os.Getenv(envGatewayURL), "scangate REST base URL (or GATEWAY_URL)")
	token := fs.String("token", os.Getenv(envGatewayAPIKey), "optional bearer token (or GATEWAY_API_KEY)")
	tenant := fs.String("tenant", defaultTenant, "tenant identifier")
	scanPath := fs.String("path", "", "path relative to SCAN_STAGING_ROOT to scan")
	timeout := fs.Duration("timeout", defaultScanTimeout, "scan-path request timeout")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "scan-path: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	parsedURL, err := validateBaseURL(*baseURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan-path: %v\n", err)
		return exitCodeUsage
	}
	if err := wire.ValidateTenant(*tenant); err != nil {
		fmt.Fprintf(os.Stderr, "scan-path: invalid --tenant: %v\n", err)
		return exitCodeUsage
	}
	trimmedPath := strings.TrimSpace(*scanPath)
	if trimmedPath == "" {
		fmt.Fprintln(os.Stderr, "scan-path: --path is required")
		return exitCodeUsage
	}
	if *timeout <= 0 {
		fmt.Fprintf(os.Stderr, "scan-path: --timeout must be positive (got %s)\n", *timeout)
		return exitCodeUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := &wire.RESTClient{
		BaseURL:     parsedURL,
		BearerToken: strings.TrimSpace(*token),
	}
	batch, err := client.ScanPath(ctx, strings.TrimSpace(*tenant), trimmedPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan-path: request %q to %s%s failed: %v\n", trimmedPath, parsedURL, wire.APIPathScanPath, err)
		return exitCodeFailure
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(batch); err != nil {
		fmt.Fprintf(os.Stderr, "scan-path: encode batch json: %v\n", err)
		return exitCodeFailure
	}

	if !allBatchItemsClean(batch) {
		return exitCodeFailure
	}
	return exitCodeSuccess
}

func allBatchItemsClean(batch wire.BatchResult) bool {
	if batch.Total == 0 || batch.Clean != batch.Total {
		return false
	}
	if batch.Blocked > 0 || batch.Infected > 0 || batch.Suspect > 0 || batch.Error > 0 {
		return false
	}
	if len(batch.Results) != batch.Total {
		return false
	}
	for _, item := range batch.Results {
		if !item.Verdict.MayReleaseClean() {
			return false
		}
	}
	return true
}

func validateBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("--url (or %s) is required", envGatewayURL)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid --url %q: %w", trimmed, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid --url %q: must use http or https with host", trimmed)
	}
	return strings.TrimRight(trimmed, "/"), nil
}
