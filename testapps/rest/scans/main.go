// Command scans queries GET /api/scans on a running scangate REST server
// with optional tenant and limit filters, and prints the ScansResponse JSON.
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
	envGatewayURL         = "GATEWAY_URL"
	envGatewayAPIKey      = "GATEWAY_API_KEY"
	defaultRequestTimeout = 15 * time.Second
	maxAuditListLimit     = 1000
	exitCodeSuccess       = 0
	exitCodeFailure       = 1
	exitCodeUsage         = 2
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("scans", flag.ContinueOnError)
	baseURL := fs.String("url", os.Getenv(envGatewayURL), "scangate REST base URL (or GATEWAY_URL)")
	token := fs.String("token", os.Getenv(envGatewayAPIKey), "optional bearer token (or GATEWAY_API_KEY)")
	tenant := fs.String("tenant", "", "optional tenant identifier filter")
	limit := fs.Int("limit", 0, "optional max audit records to return (1..1000)")
	timeout := fs.Duration("timeout", defaultRequestTimeout, "request timeout")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "scans: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	trimmedURL := strings.TrimRight(strings.TrimSpace(*baseURL), "/")
	if trimmedURL == "" {
		fmt.Fprintf(os.Stderr, "scans: --url (or %s) is required\n", envGatewayURL)
		return exitCodeUsage
	}
	parsed, err := url.ParseRequestURI(trimmedURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		fmt.Fprintf(os.Stderr, "scans: invalid --url %q: must use http or https with host\n", trimmedURL)
		return exitCodeUsage
	}

	trimmedTenant := strings.TrimSpace(*tenant)
	if trimmedTenant != "" {
		if err := wire.ValidateTenant(trimmedTenant); err != nil {
			fmt.Fprintf(os.Stderr, "scans: invalid --tenant: %v\n", err)
			return exitCodeUsage
		}
	}
	if *limit < 0 || *limit > maxAuditListLimit {
		fmt.Fprintf(os.Stderr, "scans: --limit must be between 0 and %d (got %d)\n", maxAuditListLimit, *limit)
		return exitCodeUsage
	}
	if *timeout <= 0 {
		fmt.Fprintf(os.Stderr, "scans: --timeout must be positive (got %s)\n", *timeout)
		return exitCodeUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := &wire.RESTClient{
		BaseURL:     trimmedURL,
		BearerToken: strings.TrimSpace(*token),
	}
	resp, err := client.ListScans(ctx, *limit, trimmedTenant)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scans: query %s%s (tenant=%q limit=%d) failed: %v\n", trimmedURL, wire.APIPathScans, trimmedTenant, *limit, err)
		return exitCodeFailure
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(resp); err != nil {
		fmt.Fprintf(os.Stderr, "scans: encode response json: %v\n", err)
		return exitCodeFailure
	}
	return exitCodeSuccess
}
