// Command scan-path invokes /scangate.v1.ScanGateway/ScanPath over pure-wire
// application/grpc+json, prints BatchResult JSON, and exits non-zero if any item is non-CLEAN.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"testapps/internal/wire"
)

const (
	envGatewayGRPCAddr = "GATEWAY_GRPC_ADDR"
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
	addr := fs.String("addr", os.Getenv(envGatewayGRPCAddr), "scangate gRPC host:port (or GATEWAY_GRPC_ADDR)")
	token := fs.String("token", os.Getenv(envGatewayAPIKey), "optional bearer token (or GATEWAY_API_KEY)")
	tenant := fs.String("tenant", defaultTenant, "tenant identifier")
	scanPath := fs.String("path", "", "path relative to SCAN_STAGING_ROOT to scan")
	timeout := fs.Duration("timeout", defaultScanTimeout, "scan-path RPC timeout")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "scan-path: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	trimmedAddr := strings.TrimSpace(*addr)
	if host, port, err := net.SplitHostPort(trimmedAddr); err != nil || host == "" || port == "" {
		fmt.Fprintf(os.Stderr, "scan-path: valid --addr host:port (or %s) is required\n", envGatewayGRPCAddr)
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

	conn, err := grpc.NewClient(trimmedAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan-path: dial gRPC %q: %v\n", trimmedAddr, err)
		return exitCodeFailure
	}
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if trimmedToken := strings.TrimSpace(*token); trimmedToken != "" {
		ctx = wire.WithBearerToken(ctx, trimmedToken)
	}

	batch, err := wire.NewGRPCClient(conn).ScanPath(ctx, strings.TrimSpace(*tenant), trimmedPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan-path: call %s for %q on %q failed: %v\n", wire.GRPCMethodScanPath, trimmedPath, trimmedAddr, err)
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
