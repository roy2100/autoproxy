// Package autoproxy provides an adaptive http.RoundTripper that mirrors Chrome's
// desktop networking behavior:
//   - Live OS System Proxy resolution (HTTP / HTTPS / SOCKS5 + ExceptionsList)
//   - Real-time OS monitoring for proxy, IPv4/IPv6 (TUN), and DNS changes
//   - Automatic HTTP connection-pool eviction on every network or proxy transition
//
// Currently implements native SystemConfiguration monitoring on macOS (darwin+cgo),
// and gracefully falls back to dynamic environment proxy resolution on other platforms.
package autoproxy

import (
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"time"
)

const (
	defaultDialTimeout   = 5 * time.Second
	defaultTLSTimeout    = 5 * time.Second
	defaultHeaderTimeout = 15 * time.Second
	defaultIdleTimeout   = 30 * time.Second
	defaultDebounce      = 200 * time.Millisecond
)

// ChangeEvent describes a network or proxy transition observed by Transport.
type ChangeEvent struct {
	// Keys lists the SCDynamicStore keys that triggered the change (empty for manual Reset).
	Keys []string
	// Reason is a short machine-readable label ("system_change" or custom Reset reason).
	Reason string
	// PreviousProxy is the proxy config before the transition.
	PreviousProxy ProxyConfig
	// CurrentProxy is the proxy config after the transition.
	CurrentProxy ProxyConfig
	// Generation is the monotonically increasing transport pool generation.
	Generation uint64
}

// Option configures a Transport.
type Option func(*Transport)

// WithBaseTransport overrides the factory used to construct each fresh underlying
// *http.Transport. The returned transport's Proxy field is managed by autoproxy.
func WithBaseTransport(fn func() *http.Transport) Option {
	return func(t *Transport) {
		if fn != nil {
			t.newBase = fn
		}
	}
}

// WithLogger attaches a structured logger for proxy/network change events.
func WithLogger(log *slog.Logger) Option {
	return func(t *Transport) {
		t.log = log
	}
}

// WithEnvOverride controls whether HTTPS_PROXY / HTTP_PROXY / ALL_PROXY
// environment variables take precedence over macOS SystemConfiguration.
// Enabled by default.
func WithEnvOverride(enabled bool) Option {
	return func(t *Transport) {
		t.envOverride = enabled
	}
}

// WithOnChange registers a callback invoked whenever the transport swaps its
// connection pool due to a proxy/network change or manual Reset.
func WithOnChange(fn func(ChangeEvent)) Option {
	return func(t *Transport) {
		t.onChange = fn
	}
}

// WithDebounce sets the coalescing window used to merge bursty OS network/proxy
// change notifications into a single transport reset. Defaults to 200ms.
// Passing 0 disables debouncing.
func WithDebounce(d time.Duration) Option {
	return func(t *Transport) {
		if d >= 0 {
			t.debounce = d
		}
	}
}

// Transport is an adaptive http.RoundTripper safe for concurrent use.
// Call Close when the Transport is no longer needed to stop the OS watcher.
type Transport struct {
	newBase     func() *http.Transport
	readProxy   func() ProxyConfig
	envOverride bool
	debounce    time.Duration
	log         *slog.Logger
	onChange    func(ChangeEvent)

	mu       sync.RWMutex
	tr       *http.Transport
	proxyCfg ProxyConfig
	gen      uint64
	closed   bool

	watcher *systemWatcher
}

func defaultBaseTransport() *http.Transport {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{
			MaxIdleConns:          100,
			ExpectContinueTimeout: 1 * time.Second,
			ForceAttemptHTTP2:     true,
		}
	}
	tr.DialContext = (&net.Dialer{
		Timeout:   defaultDialTimeout,
		KeepAlive: 30 * time.Second,
	}).DialContext
	tr.TLSHandshakeTimeout = defaultTLSTimeout
	tr.ResponseHeaderTimeout = defaultHeaderTimeout
	tr.IdleConnTimeout = defaultIdleTimeout
	return tr
}

// NewTransport creates an adaptive Transport and starts watching macOS
// SystemConfiguration for proxy, route (TUN), and DNS changes.
//
// It is safe to assign the returned *Transport to http.DefaultTransport: the
// initial baseline transport settings are snapshotted during NewTransport.
func NewTransport(opts ...Option) (*Transport, error) {
	t := &Transport{
		readProxy:   ReadSystemProxy,
		envOverride: true,
		debounce:    defaultDebounce,
		gen:         1,
	}
	for _, opt := range opts {
		opt(t)
	}
	if t.newBase == nil {
		template := defaultBaseTransport()
		t.newBase = func() *http.Transport {
			return template.Clone()
		}
	}

	t.proxyCfg = t.readProxy()
	t.tr = t.buildTransport()

	w, err := startSystemWatcher(t.debounce, t.handleSystemChange)
	if err != nil {
		return nil, err
	}
	t.watcher = w

	if t.log != nil {
		t.log.Info("autoproxy transport initialized",
			"proxy", t.proxyCfg.Summary(),
			"gen", t.gen,
		)
	}
	return t, nil
}

func (t *Transport) buildTransport() *http.Transport {
	tr := t.newBase()
	tr.Proxy = t.proxyForRequest
	return tr
}

func (t *Transport) proxyForRequest(req *http.Request) (*url.URL, error) {
	if t.envOverride {
		if u, ok, err := resolveEnvProxy(req); ok {
			return u, err
		}
	}
	return t.ProxyConfig().Resolve(req)
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.mu.RLock()
	tr := t.tr
	t.mu.RUnlock()
	return tr.RoundTrip(req)
}

// ProxyConfig returns the latest OS proxy configuration snapshot.
func (t *Transport) ProxyConfig() ProxyConfig {
	t.mu.RLock()
	cfg := t.proxyCfg
	t.mu.RUnlock()
	return cfg
}

// Generation returns the current underlying connection-pool generation.
func (t *Transport) Generation() uint64 {
	t.mu.RLock()
	g := t.gen
	t.mu.RUnlock()
	return g
}

// Reset refreshes the OS proxy snapshot, replaces the underlying *http.Transport,
// and closes idle connections on the previous transport.
func (t *Transport) Reset(reason string) {
	if reason == "" {
		reason = "manual_reset"
	}
	t.swapTransport(reason, nil)
}

func (t *Transport) handleSystemChange(keys []string) {
	sort.Strings(keys)
	t.swapTransport("system_change", keys)
}

func (t *Transport) swapTransport(reason string, keys []string) {
	newCfg := t.readProxy()
	newTr := t.buildTransport()

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		newTr.CloseIdleConnections()
		return
	}
	prevCfg := t.proxyCfg
	oldTr := t.tr
	t.proxyCfg = newCfg
	t.tr = newTr
	t.gen++
	gen := t.gen
	cb := t.onChange
	t.mu.Unlock()

	if oldTr != nil {
		oldTr.CloseIdleConnections()
	}

	if t.log != nil {
		t.log.Info("autoproxy transport reset",
			"reason", reason,
			"keys", keys,
			"prev_proxy", prevCfg.Summary(),
			"proxy", newCfg.Summary(),
			"gen", gen,
		)
	}
	if cb != nil {
		cb(ChangeEvent{
			Keys:          keys,
			Reason:        reason,
			PreviousProxy: prevCfg,
			CurrentProxy:  newCfg,
			Generation:    gen,
		})
	}
}

// CloseIdleConnections closes idle connections on the currently active transport.
func (t *Transport) CloseIdleConnections() {
	t.mu.RLock()
	tr := t.tr
	t.mu.RUnlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

// Close stops the OS network/proxy watcher and closes idle connections.
func (t *Transport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	tr := t.tr
	w := t.watcher
	t.watcher = nil
	t.mu.Unlock()

	var err error
	if w != nil {
		err = w.Close()
	}
	if tr != nil {
		tr.CloseIdleConnections()
	}
	return err
}
