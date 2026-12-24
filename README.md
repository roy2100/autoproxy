# autoproxy

Zero-dependency, Chrome-like adaptive `http.RoundTripper` for Go desktop services and CLI tools.

## What It Solves

Go's `http.DefaultTransport` is designed for server environments:
- It ignores macOS System Proxy settings (`SCDynamicStore` / `scutil --proxy`) and caches `HTTP_PROXY` env vars once via `sync.Once`.
- It keeps HTTP/2 and keep-alive sockets alive across network/TUN transitions, so sockets bound to a stale interface (e.g. direct `en0`/`en1` during a TUN outage, or an old proxy port) stay stuck until idle timeout or process restart.

`autoproxy.Transport` mirrors Chromium's desktop network stack:
1. **Live macOS System Proxy resolution** via `SCDynamicStoreCopyProxies` (HTTP, HTTPS, SOCKS5, and `ExceptionsList`, including macOS shorthand CIDRs like `169.254/16`, with optional env-var override).
2. **Real-time OS event monitoring** via `SCDynamicStore` + GCD watching `State:/Network/Global/{Proxies,IPv4,IPv6,DNS}` (debounced 200ms by default, configurable via `WithDebounce`).
3. **Automatic connection-pool eviction** — every proxy or interface/TUN change atomically swaps the underlying `*http.Transport` and closes idle connections on the previous pool.

On non-macOS (or non-CGO) platforms, it cleanly falls back to dynamic environment proxy resolution (`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY`).

## Usage

```go
package main

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/roy2100/autoproxy"
)

func main() {
	tr, err := autoproxy.NewTransport(
		autoproxy.WithLogger(slog.Default()),
		autoproxy.WithOnChange(func(ev autoproxy.ChangeEvent) {
			// Optional: clear cookie jars or log transitions.
		}),
	)
	if err != nil {
		panic(err)
	}
	defer tr.Close()

	client := &http.Client{
		Transport: tr,
		Timeout:   20 * time.Second,
	}
	_ = client
}
```

### Local Demo

Run the interactive probe and toggle Clash/Surge between TUN mode and System HTTP Proxy mode:

```bash
go run ./cmd/demo
```
