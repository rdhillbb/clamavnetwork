// Command scan uploads a local file to POST /api/scan on a running scangate
// REST server, prints the ScanResult JSON, and exits non-zero unless CLEAN.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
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
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	baseURL := fs.String("url", os.Getenv(envGatewayURL), "scangate REST base URL (or GATEWAY_URL)")
	token := fs.String("token", os.Getenv(envGatewayAPIKey), "optional bearer token (or GATEWAY_API_KEY)")
	tenant := fs.String("tenant", defaultTenant, "tenant identifier")
	filePath := fs.String("file", "", "local file path to upload for scanning")
	timeout := fs.Duration("timeout", defaultScanTimeout, "upload and scan timeout")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "scan: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	parsedURL, err := validateBaseURL(*baseURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: %v\n", err)
		return exitCodeUsage
	}
	if err := wire.ValidateTenant(*tenant); err != nil {
		fmt.Fprintf(os.Stderr, "scan: invalid --tenant: %v\n", err)
		return exitCodeUsage
	}
	trimmedPath := strings.TrimSpace(*filePath)
	if trimmedPath == "" {
		fmt.Fprintln(os.Stderr, "scan: --file is required")
		return exitCodeUsage
	}
	if *timeout <= 0 {
		fmt.Fprintf(os.Stderr, "scan: --timeout must be positive (got %s)\n", *timeout)
		return exitCodeUsage
	}

	f, err := os.Open(trimmedPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: open %q: %v\n", trimmedPath, err)
		return exitCodeFailure
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: stat %q: %v\n", trimmedPath, err)
		return exitCodeFailure
	}
	if info.IsDir() {
		fmt.Fprintf(os.Stderr, "scan: --file %q must be a regular file, not a directory\n", trimmedPath)
		return exitCodeUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := &wire.RESTClient{
		BaseURL:     parsedURL,
		BearerToken: strings.TrimSpace(*token),
	}
	res, err := client.ScanFile(ctx, strings.TrimSpace(*tenant), filepath.Base(trimmedPath), f)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: upload %q to %s%s failed: %v\n", trimmedPath, parsedURL, wire.APIPathScan, err)
		return exitCodeFailure
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintf(os.Stderr, "scan: encode result json: %v\n", err)
		return exitCodeFailure
	}

	if !res.Verdict.MayReleaseClean() {
		return exitCodeFailure
	}
	return exitCodeSuccess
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
