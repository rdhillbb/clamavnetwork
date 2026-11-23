// Command status invokes /scangate.v1.ScanGateway/Status over pure-wire
// application/grpc+json, prints StatusResponse JSON, and exits non-zero when not ready.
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
	envGatewayGRPCAddr    = "GATEWAY_GRPC_ADDR"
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
	addr := fs.String("addr", os.Getenv(envGatewayGRPCAddr), "scangate gRPC host:port (or GATEWAY_GRPC_ADDR)")
	token := fs.String("token", os.Getenv(envGatewayAPIKey), "optional bearer token (or GATEWAY_API_KEY)")
	timeout := fs.Duration("timeout", defaultRequestTimeout, "RPC timeout")
	if err := fs.Parse(args); err != nil {
		return exitCodeUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "status: unexpected positional arguments: %v\n", fs.Args())
		return exitCodeUsage
	}

	trimmedAddr := strings.TrimSpace(*addr)
	if host, port, err := net.SplitHostPort(trimmedAddr); err != nil || host == "" || port == "" {
		fmt.Fprintf(os.Stderr, "status: valid --addr host:port (or %s) is required\n", envGatewayGRPCAddr)
		return exitCodeUsage
	}
	if *timeout <= 0 {
		fmt.Fprintf(os.Stderr, "status: --timeout must be positive (got %s)\n", *timeout)
		return exitCodeUsage
	}

	conn, err := grpc.NewClient(trimmedAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "status: dial gRPC %q: %v\n", trimmedAddr, err)
		return exitCodeFailure
	}
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	if trimmedToken := strings.TrimSpace(*token); trimmedToken != "" {
		ctx = wire.WithBearerToken(ctx, trimmedToken)
	}

	st, err := wire.NewGRPCClient(conn).Status(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "status: call %s on %q failed: %v\n", wire.GRPCMethodStatus, trimmedAddr, err)
		return exitCodeFailure
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(st); err != nil {
		fmt.Fprintf(os.Stderr, "status: encode status json: %v\n", err)
		return exitCodeFailure
	}
	if !st.Ready {
		return exitCodeFailure
	}
	return exitCodeSuccess
}
