package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"gateway/internal/model"
	"gateway/internal/scanner"
	"gateway/internal/store"
)

const (
	grpcServiceName           = "scangate.v1.ScanGateway"
	grpcMethodScanStream      = "/" + grpcServiceName + "/ScanStream"
	grpcMethodScanPath        = "/" + grpcServiceName + "/ScanPath"
	grpcMethodStatus          = "/" + grpcServiceName + "/Status"
	grpcMethodRescanClean     = "/" + grpcServiceName + "/RescanClean"
	grpcMethodListIncidents   = "/" + grpcServiceName + "/ListIncidents"
	grpcMethodListSandboxJobs = "/" + grpcServiceName + "/ListSandboxJobs"
	grpcMethodGetSandboxJob   = "/" + grpcServiceName + "/GetSandboxJob"
	grpcProtoMetadata         = "gateway/proto/scangate.proto"
	jsonCodecName             = "json"

	grpcStreamChunkSize = 64 * 1024
	maxGRPCMessageBytes = 16 << 20
	grpcAuthMetadataKey = "authorization"
)

func init() {
	// Register the JSON codec once so static CGO_ENABLED=0 builds and callers
	// require no protoc-gen-go codegen.
	encoding.RegisterCodec(jsonCodec{})
}

type jsonCodec struct{}

func (jsonCodec) Marshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

func (jsonCodec) Unmarshal(data []byte, v any) error {
	return json.Unmarshal(data, v)
}

func (jsonCodec) Name() string {
	return jsonCodecName
}

// ScanChunk carries streamed file bytes and initial caller metadata for ScanStream.
type ScanChunk struct {
	Tenant   string `json:"tenant,omitempty"`
	Filename string `json:"filename,omitempty"`
	Data     []byte `json:"data,omitempty"`
}

// ScanPathRequest identifies a tenant and staged file or directory path for ScanPath.
type ScanPathRequest struct {
	Tenant string `json:"tenant"`
	Path   string `json:"path"`
}

// StatusRequest is the empty request payload for the gRPC Status RPC.
type StatusRequest struct{}

// RescanRequest scopes a stored-clean re-scan pass by object key prefix and/or tenant.
type RescanRequest struct {
	Prefix string `json:"prefix,omitempty"`
	Tenant string `json:"tenant,omitempty"`
}

// IncidentsRequest filters stored late-hit quarantine incidents by tenant and limit.
type IncidentsRequest struct {
	Tenant string `json:"tenant,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// SandboxJobsRequest filters background sandbox detonation jobs by tenant, status, and limit.
type SandboxJobsRequest struct {
	Tenant string                 `json:"tenant,omitempty"`
	Status model.SandboxJobStatus `json:"status,omitempty"`
	Limit  int                    `json:"limit,omitempty"`
}

// SandboxJobRequest identifies a background sandbox detonation job by job_id.
type SandboxJobRequest struct {
	JobID string `json:"job_id"`
}

// ScanGatewayServer defines the RPC handlers registered by ScanGatewayServiceDesc.
type ScanGatewayServer interface {
	ScanStream(ScanGatewayScanStreamServer) error
	ScanPath(context.Context, *ScanPathRequest) (*model.BatchResult, error)
	Status(context.Context, *StatusRequest) (*StatusResponse, error)
	RescanClean(context.Context, *RescanRequest) (*model.RescanSummary, error)
	ListIncidents(context.Context, *IncidentsRequest) (*IncidentsResponse, error)
	ListSandboxJobs(context.Context, *SandboxJobsRequest) (*SandboxJobsResponse, error)
	GetSandboxJob(context.Context, *SandboxJobRequest) (*model.SandboxJob, error)
}

// ScanGatewayScanStreamServer wraps grpc.ServerStream with typed ScanChunk/ScanResult helpers.
type ScanGatewayScanStreamServer interface {
	SendAndClose(*model.ScanResult) error
	Recv() (*ScanChunk, error)
	grpc.ServerStream
}

type scanGatewayStreamServer struct {
	grpc.ServerStream
}

func (s *scanGatewayStreamServer) SendAndClose(resp *model.ScanResult) error {
	return s.ServerStream.SendMsg(resp)
}

func (s *scanGatewayStreamServer) Recv() (*ScanChunk, error) {
	chunk := new(ScanChunk)
	if err := s.ServerStream.RecvMsg(chunk); err != nil {
		return nil, err
	}
	return chunk, nil
}

// ScanGatewayServiceDesc describes the /scangate.v1.ScanGateway gRPC service.
var ScanGatewayServiceDesc = grpc.ServiceDesc{
	ServiceName: grpcServiceName,
	HandlerType: (*ScanGatewayServer)(nil),
	Methods: []grpc.MethodDesc{
		{
			MethodName: "ScanPath",
			Handler: unaryMethodHandler(grpcMethodScanPath, func(s ScanGatewayServer, ctx context.Context, req *ScanPathRequest) (any, error) {
				return s.ScanPath(ctx, req)
			}),
		},
		{
			MethodName: "Status",
			Handler: unaryMethodHandler(grpcMethodStatus, func(s ScanGatewayServer, ctx context.Context, req *StatusRequest) (any, error) {
				return s.Status(ctx, req)
			}),
		},
		{
			MethodName: "RescanClean",
			Handler: unaryMethodHandler(grpcMethodRescanClean, func(s ScanGatewayServer, ctx context.Context, req *RescanRequest) (any, error) {
				return s.RescanClean(ctx, req)
			}),
		},
		{
			MethodName: "ListIncidents",
			Handler: unaryMethodHandler(grpcMethodListIncidents, func(s ScanGatewayServer, ctx context.Context, req *IncidentsRequest) (any, error) {
				return s.ListIncidents(ctx, req)
			}),
		},
		{
			MethodName: "ListSandboxJobs",
			Handler: unaryMethodHandler(grpcMethodListSandboxJobs, func(s ScanGatewayServer, ctx context.Context, req *SandboxJobsRequest) (any, error) {
				return s.ListSandboxJobs(ctx, req)
			}),
		},
		{
			MethodName: "GetSandboxJob",
			Handler: unaryMethodHandler(grpcMethodGetSandboxJob, func(s ScanGatewayServer, ctx context.Context, req *SandboxJobRequest) (any, error) {
				return s.GetSandboxJob(ctx, req)
			}),
		},
	},
	Streams: []grpc.StreamDesc{
		{
			StreamName:    "ScanStream",
			Handler:       scanStreamMethodHandler,
			ClientStreams: true,
		},
	},
	Metadata: grpcProtoMetadata,
}

type grpcServer struct {
	pipeline *scanner.Pipeline
	audit    store.AuditStore
}

// NewGRPCServer constructs a gRPC server with ScanGateway registered, JSON wire
// encoding forced for codec compatibility, and bearer-token interceptors enforcing auth.
func NewGRPCServer(p *scanner.Pipeline, auth AuthConfig) *grpc.Server {
	return NewGRPCServerWithAudit(p, nil, auth)
}

// NewGRPCServerWithAudit constructs a gRPC server with ScanGateway registered and an
// AuditStore wired for incident queries alongside the scan pipeline and bearer auth.
func NewGRPCServerWithAudit(p *scanner.Pipeline, audit store.AuditStore, auth AuthConfig) *grpc.Server {
	srv := grpc.NewServer(
		grpc.ForceServerCodec(jsonCodec{}),
		grpc.MaxRecvMsgSize(maxGRPCMessageBytes),
		grpc.UnaryInterceptor(unaryBearerAuthInterceptor(auth)),
		grpc.StreamInterceptor(streamBearerAuthInterceptor(auth)),
	)
	srv.RegisterService(&ScanGatewayServiceDesc, &grpcServer{
		pipeline: p,
		audit:    audit,
	})
	return srv
}

func unaryBearerAuthInterceptor(auth AuthConfig) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := authorizeGRPCContext(ctx, auth); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

func streamBearerAuthInterceptor(auth AuthConfig) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := authorizeGRPCContext(ss.Context(), auth); err != nil {
			return err
		}
		return handler(srv, ss)
	}
}

func authorizeGRPCContext(ctx context.Context, auth AuthConfig) error {
	if !auth.RequiresAuth() {
		return nil
	}
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "unauthorized: missing metadata")
	}
	vals := md.Get(grpcAuthMetadataKey)
	if len(vals) > 1 {
		return status.Error(codes.Unauthenticated, "unauthorized: multiple authorization values")
	}
	headerValue := ""
	if len(vals) == 1 {
		headerValue = vals[0]
	}
	if err := ValidateBearerToken(headerValue, auth); err != nil {
		return status.Error(codes.Unauthenticated, "unauthorized")
	}
	return nil
}

func (s *grpcServer) ScanStream(stream ScanGatewayScanStreamServer) error {
	if s.pipeline == nil {
		return status.Error(codes.Unavailable, "scan pipeline is not configured")
	}

	firstChunk, err := stream.Recv()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return status.Error(codes.InvalidArgument, "scan stream requires at least one chunk with tenant")
		}
		return mapStreamRecvError("receive initial scan chunk", err)
	}

	tenant, err := ValidateTenant(firstChunk.Tenant)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	filename := strings.TrimSpace(firstChunk.Filename)
	if strings.ContainsRune(filename, 0) {
		return status.Error(codes.InvalidArgument, "scan stream filename contains NUL byte")
	}
	if filename == "" {
		filename = defaultUploadFilename
	}

	pr, pw := io.Pipe()
	defer func() { _ = pr.Close() }()

	var streamMu sync.Mutex
	var streamErr error
	setStreamErr := func(e error) {
		streamMu.Lock()
		streamErr = e
		streamMu.Unlock()
	}
	getStreamErr := func() error {
		streamMu.Lock()
		defer streamMu.Unlock()
		return streamErr
	}

	// Stream chunks through io.Pipe so Pipeline.ScanBytes enforces the 100 MiB
	// staging cap directly on disk without buffering the full upload in memory.
	go func() {
		if writeErr := writeBytesToPipe(pw, firstChunk.Data); writeErr != nil {
			_ = pw.CloseWithError(writeErr)
			return
		}
		for {
			chunk, recvErr := stream.Recv()
			if recvErr != nil {
				if errors.Is(recvErr, io.EOF) {
					_ = pw.Close()
					return
				}
				mapped := mapStreamRecvError("receive scan chunk", recvErr)
				setStreamErr(mapped)
				_ = pw.CloseWithError(mapped)
				return
			}
			if chunkTenant := strings.TrimSpace(chunk.Tenant); chunkTenant != "" && chunkTenant != tenant {
				invalidErr := status.Errorf(codes.InvalidArgument, "conflicting tenant %q in scan stream", chunkTenant)
				setStreamErr(invalidErr)
				_ = pw.CloseWithError(invalidErr)
				return
			}
			if writeErr := writeBytesToPipe(pw, chunk.Data); writeErr != nil {
				_ = pw.CloseWithError(writeErr)
				return
			}
		}
	}()

	ctx := stream.Context()
	res := s.pipeline.ScanBytes(ctx, tenant, filename, pr)
	_ = pr.Close()

	if ctxErr := ctx.Err(); ctxErr != nil {
		return status.FromContextError(ctxErr).Err()
	}
	if err := getStreamErr(); err != nil {
		return err
	}
	return stream.SendAndClose(&res)
}

func (s *grpcServer) ScanPath(ctx context.Context, req *ScanPathRequest) (*model.BatchResult, error) {
	if s.pipeline == nil {
		return nil, status.Error(codes.Unavailable, "scan pipeline is not configured")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "scan-path request is nil")
	}
	tenant, err := ValidateTenant(req.Tenant)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if strings.TrimSpace(req.Path) == "" {
		return nil, status.Error(codes.InvalidArgument, "scan-path request requires non-empty path")
	}
	batch := s.pipeline.ScanPath(ctx, tenant, req.Path)
	return &batch, nil
}

func (s *grpcServer) Status(ctx context.Context, _ *StatusRequest) (*StatusResponse, error) {
	if s.pipeline == nil {
		return nil, status.Error(codes.Unavailable, "scan pipeline is not configured")
	}
	resp := BuildStatusResponse(s.pipeline.Status(ctx))
	return &resp, nil
}

func (s *grpcServer) RescanClean(ctx context.Context, req *RescanRequest) (*model.RescanSummary, error) {
	if s.pipeline == nil {
		return nil, status.Error(codes.Unavailable, "scan pipeline is not configured")
	}
	opts, err := validateRescanRequest(req)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	summary, err := s.pipeline.RescanClean(ctx, opts)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		return nil, status.Error(classifyRescanGRPCCode(err), err.Error())
	}
	if summary.SigVersions == nil {
		summary.SigVersions = []string{}
	}
	if summary.Incidents == nil {
		summary.Incidents = []model.IncidentRecord{}
	}
	return &summary, nil
}

func (s *grpcServer) ListIncidents(ctx context.Context, req *IncidentsRequest) (*IncidentsResponse, error) {
	incStore, err := requireIncidentStore(s.audit)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	var (
		rawTenant string
		rawLimit  int
	)
	if req != nil {
		rawTenant = req.Tenant
		rawLimit = req.Limit
	}
	limit, tenant, err := normalizeGRPCListParams(rawLimit, rawTenant)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	incidents, err := incStore.ListIncidents(ctx, limit, tenant)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		return nil, status.Errorf(codes.Internal, "list incidents failed: %v", err)
	}
	if incidents == nil {
		incidents = []model.IncidentRecord{}
	}
	return &IncidentsResponse{
		Incidents: incidents,
		Count:     len(incidents),
	}, nil
}

func (s *grpcServer) ListSandboxJobs(ctx context.Context, req *SandboxJobsRequest) (*SandboxJobsResponse, error) {
	sbxStore, err := requireSandboxStore(s.audit)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	var (
		rawTenant string
		rawStatus string
		rawLimit  int
	)
	if req != nil {
		rawTenant = req.Tenant
		rawStatus = string(req.Status)
		rawLimit = req.Limit
	}
	limit, tenant, err := normalizeGRPCListParams(rawLimit, rawTenant)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	jobStatus, err := validateSandboxJobStatusFilter(rawStatus)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	jobs, err := sbxStore.ListSandboxJobs(ctx, limit, tenant, jobStatus)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		return nil, status.Errorf(codes.Internal, "list sandbox jobs failed: %v", err)
	}
	if jobs == nil {
		jobs = []model.SandboxJob{}
	}
	return &SandboxJobsResponse{
		Jobs:  jobs,
		Count: len(jobs),
	}, nil
}

func (s *grpcServer) GetSandboxJob(ctx context.Context, req *SandboxJobRequest) (*model.SandboxJob, error) {
	sbxStore, err := requireSandboxStore(s.audit)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "get sandbox job request is nil")
	}
	jobID, err := validateSandboxJobID(req.JobID, req.JobID)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	job, err := sbxStore.GetSandboxJob(ctx, jobID)
	if err != nil {
		if errors.Is(err, store.ErrSandboxJobNotFound) {
			return nil, status.Errorf(codes.NotFound, "sandbox job %q not found", jobID)
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, status.FromContextError(ctxErr).Err()
		}
		return nil, status.Errorf(codes.Internal, "get sandbox job %q failed: %v", jobID, err)
	}
	return &job, nil
}

func normalizeGRPCListParams(rawLimit int, rawTenant string) (int, string, error) {
	if rawLimit < 0 || rawLimit > maxAuditListLimit {
		return 0, "", fmt.Errorf("invalid limit %d: must be between 1 and %d", rawLimit, maxAuditListLimit)
	}
	limit := rawLimit
	if limit == 0 {
		limit = defaultAuditListLimit
	}
	tenant := ""
	if rawTenant != "" {
		validated, err := ValidateTenant(rawTenant)
		if err != nil {
			return 0, "", err
		}
		tenant = validated
	}
	return limit, tenant, nil
}

func classifyRescanGRPCCode(err error) codes.Code {
	kind, _ := classifyRescanError(err)
	switch kind {
	case rescanErrInvalid:
		return codes.InvalidArgument
	case rescanErrStale, rescanErrUnavailable:
		return codes.Unavailable
	default:
		return codes.Internal
	}
}

func unaryMethodHandler[Req any](fullMethod string, call func(ScanGatewayServer, context.Context, *Req) (any, error)) func(any, context.Context, func(any) error, grpc.UnaryServerInterceptor) (any, error) {
	return func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
		in := new(Req)
		if err := dec(in); err != nil {
			return nil, err
		}
		s, ok := srv.(ScanGatewayServer)
		if !ok {
			return nil, status.Error(codes.Internal, "invalid ScanGateway server implementation")
		}
		if interceptor == nil {
			return call(s, ctx, in)
		}
		info := &grpc.UnaryServerInfo{
			Server:     srv,
			FullMethod: fullMethod,
		}
		handler := func(ctx context.Context, req any) (any, error) {
			return call(s, ctx, req.(*Req))
		}
		return interceptor(ctx, in, info, handler)
	}
}

func scanStreamMethodHandler(srv any, stream grpc.ServerStream) error {
	s, ok := srv.(ScanGatewayServer)
	if !ok {
		return status.Error(codes.Internal, "invalid ScanGateway server implementation")
	}
	return s.ScanStream(&scanGatewayStreamServer{ServerStream: stream})
}

func writeBytesToPipe(pw *io.PipeWriter, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	_, err := pw.Write(data)
	return err
}

func mapStreamRecvError(op string, err error) error {
	if st, ok := status.FromError(err); ok {
		return st.Err()
	}
	if ctxStatus := status.FromContextError(err); ctxStatus.Code() != codes.Unknown {
		return ctxStatus.Err()
	}
	return status.Errorf(codes.Internal, "%s: %v", op, err)
}

// GRPCClient invokes ScanGateway RPCs over a grpc.ClientConn using JSON encoding.
type GRPCClient struct {
	conn *grpc.ClientConn
}

// NewGRPCClient wraps conn with typed ScanBytes, ScanPath, and Status RPC helpers.
func NewGRPCClient(conn *grpc.ClientConn) *GRPCClient {
	return &GRPCClient{conn: conn}
}

// WithBearerToken attaches a Bearer authorization metadata header to an outgoing gRPC context.
func WithBearerToken(ctx context.Context, token string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return metadata.AppendToOutgoingContext(ctx, grpcAuthMetadataKey, bearerScheme+" "+token)
}

// ScanBytes streams r in bounded chunks to ScanStream and returns the resulting ScanResult.
func (c *GRPCClient) ScanBytes(ctx context.Context, tenant, filename string, r io.Reader) (model.ScanResult, error) {
	if c == nil || c.conn == nil {
		return model.ScanResult{}, errors.New("grpc scan bytes: client connection is nil")
	}
	if r == nil {
		return model.ScanResult{}, errors.New("grpc scan bytes: input reader is nil")
	}

	// A local read failure must abort the RPC, not signal a successful EOF
	// that lets the server scan and release a truncated upload.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := c.conn.NewStream(ctx, &ScanGatewayServiceDesc.Streams[0], grpcMethodScanStream, grpc.CallContentSubtype(jsonCodecName))
	if err != nil {
		return model.ScanResult{}, fmt.Errorf("open grpc scan stream: %w", err)
	}

	buf := make([]byte, grpcStreamChunkSize)
	sentFirst := false
	for {
		n, readErr := r.Read(buf)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return model.ScanResult{}, fmt.Errorf("read grpc scan input: %w", readErr)
		}
		if n > 0 || !sentFirst {
			chunk := &ScanChunk{Data: buf[:n]}
			if !sentFirst {
				chunk.Tenant = tenant
				chunk.Filename = filename
				sentFirst = true
			}
			if sendErr := stream.SendMsg(chunk); sendErr != nil {
				if errors.Is(sendErr, io.EOF) {
					break
				}
				return model.ScanResult{}, fmt.Errorf("send grpc scan chunk: %w", sendErr)
			}
		}
		if readErr != nil {
			break
		}
	}

	if err := stream.CloseSend(); err != nil {
		return model.ScanResult{}, fmt.Errorf("close grpc scan stream: %w", err)
	}
	var resp model.ScanResult
	if err := stream.RecvMsg(&resp); err != nil {
		return model.ScanResult{}, fmt.Errorf("receive grpc scan response: %w", err)
	}
	return resp, nil
}

// ScanPath invokes the unary ScanPath RPC for a staged file or directory path pointer.
func (c *GRPCClient) ScanPath(ctx context.Context, tenant, rawPath string) (model.BatchResult, error) {
	return invokeUnary[ScanPathRequest, model.BatchResult](c, ctx, grpcMethodScanPath, "scan path", &ScanPathRequest{
		Tenant: tenant,
		Path:   rawPath,
	})
}

// Status invokes the unary Status RPC to inspect engine readiness and signature freshness.
func (c *GRPCClient) Status(ctx context.Context) (StatusResponse, error) {
	return invokeUnary[StatusRequest, StatusResponse](c, ctx, grpcMethodStatus, "status", &StatusRequest{})
}

// RescanClean invokes the unary RescanClean RPC to re-scan stored clean objects.
func (c *GRPCClient) RescanClean(ctx context.Context, prefix, tenant string) (model.RescanSummary, error) {
	return invokeUnary[RescanRequest, model.RescanSummary](c, ctx, grpcMethodRescanClean, "rescan clean", &RescanRequest{
		Prefix: prefix,
		Tenant: tenant,
	})
}

// ListIncidents invokes the unary ListIncidents RPC to list quarantined late-hit incidents.
func (c *GRPCClient) ListIncidents(ctx context.Context, limit int, tenant string) (IncidentsResponse, error) {
	return invokeUnary[IncidentsRequest, IncidentsResponse](c, ctx, grpcMethodListIncidents, "list incidents", &IncidentsRequest{
		Tenant: tenant,
		Limit:  limit,
	})
}

// ListSandboxJobs invokes the unary ListSandboxJobs RPC to list background sandbox detonation jobs.
func (c *GRPCClient) ListSandboxJobs(ctx context.Context, limit int, tenant string, jobStatus model.SandboxJobStatus) (SandboxJobsResponse, error) {
	return invokeUnary[SandboxJobsRequest, SandboxJobsResponse](c, ctx, grpcMethodListSandboxJobs, "list sandbox jobs", &SandboxJobsRequest{
		Tenant: tenant,
		Status: jobStatus,
		Limit:  limit,
	})
}

// GetSandboxJob invokes the unary GetSandboxJob RPC to retrieve a single sandbox detonation job by ID.
func (c *GRPCClient) GetSandboxJob(ctx context.Context, jobID string) (model.SandboxJob, error) {
	return invokeUnary[SandboxJobRequest, model.SandboxJob](c, ctx, grpcMethodGetSandboxJob, "get sandbox job", &SandboxJobRequest{
		JobID: jobID,
	})
}

func invokeUnary[Req any, Resp any](c *GRPCClient, ctx context.Context, method, op string, req *Req) (Resp, error) {
	var zero Resp
	if c == nil || c.conn == nil {
		return zero, fmt.Errorf("grpc %s: client connection is nil", op)
	}
	var resp Resp
	if err := c.conn.Invoke(ctx, method, req, &resp, grpc.CallContentSubtype(jsonCodecName)); err != nil {
		return zero, fmt.Errorf("invoke grpc %s: %w", op, err)
	}
	return resp, nil
}
