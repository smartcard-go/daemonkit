package ipc_test

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/daemonkit/ipc"
)

func TestDefaultSocketPath(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(t.TempDir(), "run"))
	got := ipc.DefaultSocketPath("myapp", "my.sock")
	if !strings.HasSuffix(got, filepath.Join("run", "myapp", "my.sock")) {
		t.Fatalf("DefaultSocketPath = %q, expected suffix run/myapp/my.sock", got)
	}
	def := ipc.DefaultSocketPath("", "")
	if !strings.HasSuffix(def, filepath.Join("daemon", "daemon.sock")) {
		t.Fatalf("DefaultSocketPath(\"\", \"\") = %q, expected daemon/daemon.sock", def)
	}
}

func TestUnixPeerCredsOverH2C(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "run", "test.sock")
	ln, cleanup, err := ipc.ListenUnix(sockPath)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer cleanup()

	mux := http.NewServeMux()
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		cred, perr, ok := ipc.PeerFromContext(r.Context())
		if !ok || perr != nil {
			http.Error(w, "missing peer cred", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(strconv.Itoa(int(cred.UID)) + ":" + strconv.Itoa(int(cred.PID)) + ":" + cred.Exe))
	})

	httpSrv := ipc.NewHTTPServer(mux, nil)
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	client := ipc.NewClientHTTP(sockPath)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://daemon.local/whoami", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if !resp.ProtoAtLeast(2, 0) {
		t.Fatalf("expected HTTP/2 h2c response, got %s", resp.Proto)
	}
	var buf [512]byte
	n, _ := resp.Body.Read(buf[:])
	parts := strings.SplitN(string(buf[:n]), ":", 3)
	if len(parts) != 3 || parts[0] != strconv.Itoa(os.Getuid()) || parts[1] != strconv.Itoa(os.Getpid()) || parts[2] == "" {
		t.Fatalf("unexpected peer payload %q (want uid=%d pid=%d)", string(buf[:n]), os.Getuid(), os.Getpid())
	}
}

func TestListenUnixHardening(t *testing.T) {
	dir := t.TempDir()
	insecureDir := filepath.Join(dir, "insecure")
	if err := os.Mkdir(insecureDir, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(insecureDir, 0o755)
	if _, _, err := ipc.ListenUnix(filepath.Join(insecureDir, "daemon.sock")); err == nil {
		t.Fatal("expected ListenUnix to reject group/world-readable socket directory")
	}

	stalePath := filepath.Join(dir, "sec", "daemon.sock")
	if err := os.Mkdir(filepath.Dir(stalePath), 0o700); err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: stalePath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	rawLn.SetUnlinkOnClose(false)
	_ = rawLn.Close()

	ln, cleanup, err := ipc.ListenUnix(stalePath)
	if err != nil {
		t.Fatalf("ListenUnix should recover stale socket, got: %v", err)
	}
	defer cleanup()

	if _, _, err := ipc.ListenUnix(stalePath); err == nil {
		t.Fatal("expected ListenUnix to reject already-active socket")
	}
	_ = ln
}
