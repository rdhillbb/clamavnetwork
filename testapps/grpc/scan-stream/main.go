// Command scan-stream streams a local file in 64 KiB chunks to
// /scangate.v1.ScanGateway/ScanStream over pure-wire application/grpc+json,
// prints ScanResult JSON, and exits non-zero unless CLEAN.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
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
	fs := flag.NewFlagSet("scan-stream", flag.ContinueOnError)
	addr := fs.String("addr", os.Getenv(envGatewayGRPCAddr), "scangate gRPC host:port (or GATEWAY_GRPC_ADDR)")
	token := fs.String("token", os.Getenv(envGatewayAPIKey), "optional bearer token (or GATEWAY_API_KEY)")
	tenant := fs.String("tenant", defaultTenant, "tenant identifier")
	filePath := fs.String("file", "", "local file path to stream for scanning")
	timeout := fs.Duration("timeout", defaultScanTimeout, "stream and scan timeout")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "scan-stream: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	trimmedAddr := strings.TrimSpace(*addr)
	if host, port, err := net.SplitHostPort(trimmedAddr); err != nil || host == "" || port == "" {
		fmt.Fprintf(os.Stderr, "scan-stream: valid --addr host:port (or %s) is required\n", envGatewayGRPCAddr)
		return exitCodeUsage
	}
	if err := wire.ValidateTenant(*tenant); err != nil {
		fmt.Fprintf(os.Stderr, "scan-stream: invalid --tenant: %v\n", err)
		return exitCodeUsage
	}
	trimmedPath := strings.TrimSpace(*filePath)
	if trimmedPath == "" {
		fmt.Fprintln(os.Stderr, "scan-stream: --file is required")
		return exitCodeUsage
	}
	if *timeout <= 0 {
		fmt.Fprintf(os.Stderr, "scan-stream: --timeout must be positive (got %s)\n", *timeout)
		return exitCodeUsage
	}

	f, err := os.Open(trimmedPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan-stream: open %q: %v\n", trimmedPath, err)
		return exitCodeFailure
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan-stream: stat %q: %v\n", trimmedPath, err)
		return exitCodeFailure
	}
	if info.IsDir() {
		fmt.Fprintf(os.Stderr, "scan-stream: --file %q must be a regular file, not a directory\n", trimmedPath)
		return exitCodeUsage
	}

	conn, err := grpc.NewClient(trimmedAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan-stream: dial gRPC %q: %v\n", trimmedAddr, err)
		return exitCodeFailure
	}
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if trimmedToken := strings.TrimSpace(*token); trimmedToken != "" {
		ctx = wire.WithBearerToken(ctx, trimmedToken)
	}

	res, err := wire.NewGRPCClient(conn).ScanStream(
		ctx,
		strings.TrimSpace(*tenant),
		filepath.Base(trimmedPath),
		f,
		wire.DefaultGRPCChunkSize,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan-stream: stream %q to %s on %q failed: %v\n", trimmedPath, wire.GRPCMethodScanStream, trimmedAddr, err)
		return exitCodeFailure
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(res); err != nil {
		fmt.Fprintf(os.Stderr, "scan-stream: encode result json: %v\n", err)
		return exitCodeFailure
	}
	if !res.Verdict.MayReleaseClean() {
		return exitCodeFailure
	}
	return exitCodeSuccess
}
