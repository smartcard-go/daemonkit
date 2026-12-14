// Package ipc implements Unix domain socket transport, kernel-verified peer
// credential extraction, and HTTP/2 (h2c) over UDS wiring.
package ipc

import (
	"context"
	"fmt"
)

// PeerCred represents the kernel-authenticated caller across a Unix domain socket.
type PeerCred struct {
	UID  uint32
	GID  uint32
	PID  int32
	Comm string
	Exe  string
}

// String returns a human-readable identifier for the peer process.
func (p PeerCred) String() string {
	switch {
	case p.Comm != "" && p.PID > 0:
		return fmt.Sprintf("%s (pid %d, uid %d)", p.Comm, p.PID, p.UID)
	case p.PID > 0:
		return fmt.Sprintf("pid %d (uid %d)", p.PID, p.UID)
	default:
		return fmt.Sprintf("uid %d", p.UID)
	}
}

type peerContextKey struct{}

type peerContextValue struct {
	cred PeerCred
	err  error
}

// WithPeer attaches a verified PeerCred (or extraction error) to ctx.
func WithPeer(ctx context.Context, cred PeerCred, err error) context.Context {
	return context.WithValue(ctx, peerContextKey{}, peerContextValue{cred: cred, err: err})
}

// PeerFromContext returns the verified PeerCred attached to ctx, if any.
func PeerFromContext(ctx context.Context) (PeerCred, error, bool) {
	v, ok := ctx.Value(peerContextKey{}).(peerContextValue)
	if !ok {
		return PeerCred{}, nil, false
	}
	return v.cred, v.err, true
}
