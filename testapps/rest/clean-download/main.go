// Command clean-download downloads a verified clean object via GET /api/clean/{key},
// enforces safe download headers (attachment, nosniff, no-store), and writes the bytes.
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
	defaultRequestTimeout = 30 * time.Second
	outputFilePerm        = 0o640
	headerContentType     = "Content-Type"
	headerContentDispos   = "Content-Disposition"
	headerNoSniff         = "X-Content-Type-Options"
	headerCacheControl    = "Cache-Control"
	attachmentPrefix      = "attachment; filename="
	noSniffValue          = "nosniff"
	cacheNoStoreValue     = "no-store"
	exitCodeSuccess       = 0
	exitCodeFailure       = 1
	exitCodeUsage         = 2
)

type downloadSummary struct {
	Key                 string `json:"key"`
	OutPath             string `json:"out_path"`
	Bytes               int    `json:"bytes"`
	ContentType         string `json:"content_type"`
	ContentDisposition  string `json:"content_disposition"`
	XContentTypeOptions string `json:"x_content_type_options"`
	CacheControl        string `json:"cache_control"`
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("clean-download", flag.ContinueOnError)
	baseURL := fs.String("url", os.Getenv(envGatewayURL), "scangate REST base URL (or GATEWAY_URL)")
	token := fs.String("token", os.Getenv(envGatewayAPIKey), "optional bearer token (or GATEWAY_API_KEY)")
	key := fs.String("key", "", "clean storage_ref key returned on a CLEAN scan")
	outPath := fs.String("out", "", "destination file path (writes raw bytes to stdout when empty)")
	timeout := fs.Duration("timeout", defaultRequestTimeout, "download timeout")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "clean-download: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	trimmedURL := strings.TrimRight(strings.TrimSpace(*baseURL), "/")
	if trimmedURL == "" {
		fmt.Fprintf(os.Stderr, "clean-download: --url (or %s) is required\n", envGatewayURL)
		return exitCodeUsage
	}
	parsed, err := url.ParseRequestURI(trimmedURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		fmt.Fprintf(os.Stderr, "clean-download: invalid --url %q: must use http or https with host\n", trimmedURL)
		return exitCodeUsage
	}

	trimmedKey := strings.TrimSpace(*key)
	if trimmedKey == "" {
		fmt.Fprintln(os.Stderr, "clean-download: --key is required")
		return exitCodeUsage
	}
	if *timeout <= 0 {
		fmt.Fprintf(os.Stderr, "clean-download: --timeout must be positive (got %s)\n", *timeout)
		return exitCodeUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	client := &wire.RESTClient{
		BaseURL:     trimmedURL,
		BearerToken: strings.TrimSpace(*token),
	}
	body, headers, err := client.DownloadClean(ctx, trimmedKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "clean-download: download %s%s%s failed: %v\n", trimmedURL, wire.APIPathCleanPrefix, trimmedKey, err)
		return exitCodeFailure
	}
	if err := verifySafeHeaders(headers); err != nil {
		fmt.Fprintf(os.Stderr, "clean-download: unsafe response headers for %q: %v\n", trimmedKey, err)
		return exitCodeFailure
	}

	trimmedOut := strings.TrimSpace(*outPath)
	if trimmedOut == "" {
		if _, err := os.Stdout.Write(body); err != nil {
			fmt.Fprintf(os.Stderr, "clean-download: write stdout for %q: %v\n", trimmedKey, err)
			return exitCodeFailure
		}
		return exitCodeSuccess
	}

	if err := os.WriteFile(trimmedOut, body, outputFilePerm); err != nil {
		fmt.Fprintf(os.Stderr, "clean-download: write %q for %q: %v\n", trimmedOut, trimmedKey, err)
		return exitCodeFailure
	}

	summary := downloadSummary{
		Key:                 trimmedKey,
		OutPath:             trimmedOut,
		Bytes:               len(body),
		ContentType:         headers.Get(headerContentType),
		ContentDisposition:  headers.Get(headerContentDispos),
		XContentTypeOptions: headers.Get(headerNoSniff),
		CacheControl:        headers.Get(headerCacheControl),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(summary); err != nil {
		fmt.Fprintf(os.Stderr, "clean-download: encode summary json: %v\n", err)
		return exitCodeFailure
	}
	return exitCodeSuccess
}

func verifySafeHeaders(headers http.Header) error {
	if strings.TrimSpace(headers.Get(headerContentType)) == "" {
		return fmt.Errorf("missing %s header", headerContentType)
	}
	if disp := headers.Get(headerContentDispos); !strings.HasPrefix(disp, attachmentPrefix) {
		return fmt.Errorf("%s=%q does not start with %q", headerContentDispos, disp, attachmentPrefix)
	}
	if nosniff := headers.Get(headerNoSniff); nosniff != noSniffValue {
		return fmt.Errorf("%s=%q, want %q", headerNoSniff, nosniff, noSniffValue)
	}
	if cc := headers.Get(headerCacheControl); cc != cacheNoStoreValue {
		return fmt.Errorf("%s=%q, want %q", headerCacheControl, cc, cacheNoStoreValue)
	}
	return nil
}
