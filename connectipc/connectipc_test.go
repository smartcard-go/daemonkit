package connectipc_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"buf.build/go/protovalidate"
	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/connect/v2/connectinprocess"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/smartcard-go/daemonkit/connectipc"
	"github.com/smartcard-go/daemonkit/ipc"
	"github.com/smartcard-go/clikit/logging"
)

var echoSpec = connect.Spec{
	Procedure:  "/daemonkit.test.v1.EchoService/Echo",
	StreamType: connect.StreamTypeUnary,
}

func startConnectUDS(t *testing.T, interceptors ...connect.ServerInterceptor) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "run", "test.sock")
	ln, cleanup, err := ipc.ListenUnix(sockPath)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	t.Cleanup(cleanup)

	srv := connect.NewServer(interceptors...)
	srv.Register(connect.Method{
		Spec: echoSpec,
		Handler: func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
			var req wrapperspb.StringValue
			if err := stream.Receive(&req); err != nil {
				return err
			}
			return stream.Send(&wrapperspb.StringValue{Value: "echo:" + req.Value})
		},
	})
	mux := http.NewServeMux()
	connecthttp.Mount(mux, srv)

	httpSrv := ipc.NewHTTPServer(mux, nil)
	go func() { _ = httpSrv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	})
	return sockPath
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type stubValidator struct {
	errFor func(proto.Message) error
	calls  int
}

func (s *stubValidator) Validate(msg proto.Message, _ ...protovalidate.ValidationOption) error {
	s.calls++
	if s.errFor != nil {
		return s.errFor(msg)
	}
	return nil
}

type eofStream struct {
	connect.ServerStream
}

func (eofStream) Receive(any) error { return io.EOF }

func TestPeerAuthAndValidateOverUDS(t *testing.T) {
	var logBuf syncBuffer
	logger, err := logging.New(logging.Config{Level: "info", Format: "text"}, &logBuf)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	val := &stubValidator{
		errFor: func(m proto.Message) error {
			if sv, ok := m.(*wrapperspb.StringValue); ok && sv.Value == "bad" {
				return errors.New("value must not be bad")
			}
			return nil
		},
	}

	sockPath := startConnectUDS(
		t,
		connectipc.NewPeerAuthInterceptor(connectipc.PeerAuthConfig{
			AllowedExes: []string{exe},
			Logger:      logger,
		}),
		connectipc.MustNewValidateInterceptor(val),
	)

	client := connect.NewClient(connecthttp.NewTransport(ipc.NewClientHTTP(sockPath), "http://daemon.local"))

	var okRes wrapperspb.StringValue
	if err := client.CallUnary(t.Context(), echoSpec, &wrapperspb.StringValue{Value: "hello"}, &okRes); err != nil {
		t.Fatalf("CallUnary(hello): %v", err)
	}
	if okRes.Value != "echo:hello" {
		t.Fatalf("got %q, want \"echo:hello\"", okRes.Value)
	}

	var badRes wrapperspb.StringValue
	err = client.CallUnary(t.Context(), echoSpec, &wrapperspb.StringValue{Value: "bad"}, &badRes)
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("CallUnary(bad) code = %v (%v), want InvalidArgument", connect.CodeOf(err), err)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logBuf.String(), "peer.pid=") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(logBuf.String(), "peer.pid=") {
		t.Fatalf("expected peer audit log, got:\n%s", logBuf.String())
	}
}

func TestPeerAuthDeniedAndInProcess(t *testing.T) {
	wrongUID := uint32(os.Getuid() + 1)
	sockWrongUID := startConnectUDS(t, connectipc.NewPeerAuthInterceptor(connectipc.PeerAuthConfig{
		AllowedUID: &wrongUID,
	}))
	c1 := connect.NewClient(connecthttp.NewTransport(ipc.NewClientHTTP(sockWrongUID), "http://daemon.local"))
	var res wrapperspb.StringValue
	if err := c1.CallUnary(t.Context(), echoSpec, &wrapperspb.StringValue{Value: "x"}, &res); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("wrong UID code = %v (%v), want PermissionDenied", connect.CodeOf(err), err)
	}

	sockWrongExe := startConnectUDS(t, connectipc.NewPeerAuthInterceptor(connectipc.PeerAuthConfig{
		AllowedExes: []string{"/definitely/not/this/binary"},
	}))
	c2 := connect.NewClient(connecthttp.NewTransport(ipc.NewClientHTTP(sockWrongExe), "http://daemon.local"))
	if err := c2.CallUnary(t.Context(), echoSpec, &wrapperspb.StringValue{Value: "x"}, &res); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("wrong exe code = %v (%v), want PermissionDenied", connect.CodeOf(err), err)
	}

	// Verify AllowInProcess works with connectinprocess and default protovalidate.
	srv := connect.NewServer(
		connectipc.NewPeerAuthInterceptor(connectipc.PeerAuthConfig{AllowInProcess: true}),
		connectipc.MustNewValidateInterceptor(),
	)
	srv.Register(connect.Method{
		Spec: echoSpec,
		Handler: func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
			var req wrapperspb.StringValue
			if err := stream.Receive(&req); err != nil {
				return err
			}
			return stream.Send(&wrapperspb.StringValue{Value: req.Value})
		},
	})
	inProc := connect.NewClient(connectinprocess.New(srv))
	if err := inProc.CallUnary(t.Context(), echoSpec, &wrapperspb.StringValue{Value: "inproc"}, &res); err != nil || res.Value != "inproc" {
		t.Fatalf("in-process CallUnary = (%q, %v), want \"inproc\"", res.Value, err)
	}
}

func TestValidateInterceptorEOFIgnoresValidator(t *testing.T) {
	val := &stubValidator{}
	ic, err := connectipc.NewValidateInterceptor(val)
	if err != nil {
		t.Fatal(err)
	}
	handler := ic(func(_ context.Context, _ connect.Spec, stream connect.ServerStream) error {
		return stream.Receive(&wrapperspb.StringValue{})
	})
	if got := handler(t.Context(), echoSpec, eofStream{}); !errors.Is(got, io.EOF) {
		t.Fatalf("Receive on EOF returned %v, want io.EOF", got)
	}
	if val.calls != 0 {
		t.Fatalf("validator called %d times on io.EOF, want 0", val.calls)
	}
}
