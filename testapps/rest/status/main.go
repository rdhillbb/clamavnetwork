// Command status queries GET /api/status on a running scangate REST server,
// prints the decoded StatusResponse JSON, and exits non-zero when not ready.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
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
	exitCodeSuccess       = 0
	exitCodeFailure       = 1
	exitCodeUsage         = 2
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	baseURL := fs.String("url", os.Getenv(envGatewayURL), "scangate REST base URL (or GATEWAY_URL)")
	token := fs.String("token", os.Getenv(envGatewayAPIKey), "optional bearer token (or GATEWAY_API_KEY)")
	timeout := fs.Duration("timeout", defaultRequestTimeout, "request timeout")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "status: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	parsedURL, err := validateBaseURL(*baseURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "status: %v\n", err)
		return exitCodeUsage
	}
	if *timeout <= 0 {
		fmt.Fprintf(os.Stderr, "status: --timeout must be positive (got %s)\n", *timeout)
		return exitCodeUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := &wire.RESTClient{
		BaseURL:     parsedURL,
		BearerToken: strings.TrimSpace(*token),
	}
	st, code, err := client.Status(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "status: query %s%s failed: %v\n", parsedURL, wire.APIPathStatus, err)
		return exitCodeFailure
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(st); err != nil {
		fmt.Fprintf(os.Stderr, "status: encode status json: %v\n", err)
		return exitCodeFailure
	}

	if code != http.StatusOK || !st.Ready {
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
