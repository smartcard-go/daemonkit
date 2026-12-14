# smartcard-go/daemonkit

Pure-Go (`CGO_ENABLED=0`) security primitives for local daemons on Linux and macOS, extracted from [`smartcard-go/bitwarden`](https://github.com/smartcard-go/bitwarden).

## Packages

- **`memsec`**: `memguard` locked/guarded key enclaves with generic [`Secret.OpenDo`](memsec/enclave.go), Go 1.27 `GOEXPERIMENT=runtimesecret` (`runtime/secret.Do`) integration, explicit byte wiping, and `PR_SET_DUMPABLE=0` / `RLIMIT_CORE=0` process hardening.
- **`ipc`**: Hardened `0700`/`0600` Unix domain socket creation with stale-socket recovery, kernel peer credential extraction (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` + `LOCAL_PEERPID` on macOS), and prior-knowledge HTTP/2 (`h2c`) transport wiring.
- **`connectipc`**: Connect-RPC v2 (`connectrpc.com/connect/v2`) server interceptors for kernel Unix peer authentication/exe allowlisting/audit logging (`NewPeerAuthInterceptor`) and direct `buf.build/go/protovalidate` validation (`NewValidateInterceptor`, with zero Connect v1 transitive dependency).
- **`syslock`**: OS screen-lock, suspend/wake, clock-jump sleep-resume detection, and `SIGUSR1` watchers (Linux `login1` & ScreenSaver D-Bus via `godbus/dbus/v5`; macOS `CGSSessionScreenIsLocked` via `ioreg`).

## Verification

```sh
make check
```
