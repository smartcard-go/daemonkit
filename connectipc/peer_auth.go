// Package connectipc provides Connect-RPC v2 server interceptors for kernel
// Unix peer credential enforcement and direct buf.build/go/protovalidate
// message validation.
package connectipc

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"connectrpc.com/connect/v2"

	"github.com/smartcard-go/daemonkit/ipc"
)

// PeerAuthConfig configures Unix peer credential authorization and RPC audit logging.
type PeerAuthConfig struct {
	// AllowedUID restricts RPC access to callers running under this UID.
	// If nil, defaults to the current process UID (os.Getuid()).
	AllowedUID *uint32
	// AllowedExes optionally restricts callers to specific resolved executable paths.
	AllowedExes []string
	// AllowInProcess permits RPCs lacking network peer credentials (e.g. connectinprocess tests).
	AllowInProcess bool
	// Logger receives structured audit logs for every RPC invocation.
	Logger *slog.Logger
}

// NewPeerAuthInterceptor returns a Connect-RPC v2 ServerInterceptor that verifies
// Unix domain socket peer credentials on every unary and streaming RPC and emits
// structured slog audit logs.
func NewPeerAuthInterceptor(cfg PeerAuthConfig) connect.ServerInterceptor {
	allowedUID := uint32(os.Getuid())
	if cfg.AllowedUID != nil {
		allowedUID = *cfg.AllowedUID
	}

	resolvedExes := make([]string, 0, len(cfg.AllowedExes))
	for _, p := range cfg.AllowedExes {
		if p == "" {
			continue
		}
		if rp, err := filepath.EvalSymlinks(p); err == nil {
			resolvedExes = append(resolvedExes, rp)
		} else {
			resolvedExes = append(resolvedExes, filepath.Clean(p))
		}
	}

	return func(next connect.ServerFunc) connect.ServerFunc {
		return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
			start := time.Now()
			cred, err := authorizePeer(ctx, allowedUID, resolvedExes, cfg.AllowInProcess)
			if err != nil {
				if cfg.Logger != nil {
					cfg.Logger.Warn("rpc peer denied",
						"procedure", spec.Procedure,
						"peer.uid", cred.UID,
						"peer.pid", cred.PID,
						"peer.comm", cred.Comm,
						"peer.exe", cred.Exe,
						"error", err,
					)
				}
				return err
			}

			callErr := next(ctx, spec, stream)
			if cfg.Logger != nil {
				attrs := []any{
					"procedure", spec.Procedure,
					"peer.uid", cred.UID,
					"peer.gid", cred.GID,
					"peer.pid", cred.PID,
					"peer.comm", cred.Comm,
					"peer.exe", cred.Exe,
					"duration", time.Since(start),
				}
				if callErr != nil {
					attrs = append(attrs, "code", connect.CodeOf(callErr).String(), "error", callErr)
					cfg.Logger.Warn("rpc completed with error", attrs...)
				} else {
					cfg.Logger.Info("rpc completed", attrs...)
				}
			}
			return callErr
		}
	}
}

func authorizePeer(ctx context.Context, allowedUID uint32, allowedExes []string, allowInProcess bool) (ipc.PeerCred, error) {
	cred, peerErr, ok := ipc.PeerFromContext(ctx)
	if !ok {
		if allowInProcess {
			if _, hasInfo := connect.CallInfoForServerContext(ctx); hasInfo {
				return ipc.PeerCred{
					UID:  allowedUID,
					GID:  uint32(os.Getgid()),
					PID:  int32(os.Getpid()),
					Comm: "inprocess",
				}, nil
			}
		}
		return ipc.PeerCred{}, connect.NewError(connect.CodePermissionDenied, "missing unix peer credentials")
	}
	if peerErr != nil {
		return cred, connect.NewError(connect.CodePermissionDenied, "invalid unix peer credentials")
	}
	if cred.UID != allowedUID {
		return cred, connect.Errorf(connect.CodePermissionDenied, "peer uid %d is not authorized", cred.UID)
	}
	if len(allowedExes) > 0 {
		exe := cred.Exe
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		if exe == "" || !slices.Contains(allowedExes, exe) {
			return cred, connect.Errorf(connect.CodePermissionDenied, "peer executable %q is not in allowlist", cred.Exe)
		}
	}
	return cred, nil
}
