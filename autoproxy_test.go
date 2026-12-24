package autoproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

func TestProxyConfigResolve(t *testing.T) {
	cfg := ProxyConfig{
		HTTPEnabled:  true,
		HTTPHost:     "127.0.0.1",
		HTTPPort:     7890,
		HTTPSEnabled: true,
		HTTPSHost:    "127.0.0.1",
		HTTPSPort:    7891,
		SOCKSEnabled: true,
		SOCKSHost:    "127.0.0.1",
		SOCKSPort:    7892,
		Exceptions:   []string{"localhost", "127.0.0.1", "*.local", "169.254/16", "10/8", "192.168.0.0/16", "<local>"},
	}

	cases := []struct {
		name string
		url  string
		want string
	}{
		{"https proxy", "https://query2.finance.yahoo.com/v8/chart", "http://127.0.0.1:7891"},
		{"http proxy", "http://example.com/path", "http://127.0.0.1:7890"},
		{"bypass localhost", "http://localhost:8787/healthz", ""},
		{"bypass loopback ip", "http://127.0.0.1:8787/healthz", ""},
		{"bypass wildcard local", "http://nas.local/api", ""},
		{"bypass macOS shorthand cidr 169.254/16", "http://169.254.10.20/", ""},
		{"bypass macOS shorthand cidr 10/8", "https://10.0.0.5/", ""},
		{"bypass standard cidr", "http://192.168.1.8:8080/", ""},
		{"bypass <local> unqualified host", "http://intranet/status", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			got, err := cfg.Resolve(req)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			gotStr := ""
			if got != nil {
				gotStr = got.String()
			}
			if gotStr != tc.want {
				t.Fatalf("Resolve(%s) = %q, want %q", tc.url, gotStr, tc.want)
			}
		})
	}
}

func TestProxyConfigSOCKSFallbackAndDirect(t *testing.T) {
	socksOnly := ProxyConfig{
		SOCKSEnabled: true,
		SOCKSHost:    "127.0.0.1",
		SOCKSPort:    1080,
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com", nil)
	got, err := socksOnly.Resolve(req)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got == nil || got.String() != "socks5://127.0.0.1:1080" {
		t.Fatalf("expected socks5 fallback, got %v", got)
	}

	direct := ProxyConfig{}
	got, err = direct.Resolve(req)
	if err != nil || got != nil {
		t.Fatalf("expected direct (nil, nil), got (%v, %v)", got, err)
	}
}

func TestEnvOverrideDynamic(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/v1", nil)

	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
	t.Setenv("NO_PROXY", "")
	u, ok, err := resolveEnvProxy(req)
	if err != nil || !ok || u == nil || u.String() != "http://127.0.0.1:9999" {
		t.Fatalf("expected env proxy 9999, got (%v, %v, %v)", u, ok, err)
	}

	// Changing NO_PROXY dynamically takes effect immediately (no sync.Once lock-in).
	t.Setenv("NO_PROXY", "example.com")
	u, ok, err = resolveEnvProxy(req)
	if err != nil || !ok || u != nil {
		t.Fatalf("expected NO_PROXY bypass (nil, true, nil), got (%v, %v, %v)", u, ok, err)
	}
}

func TestTransportRoundTripSwitchAndReset(t *testing.T) {
	// Direct target server.
	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct-ok"))
	}))
	defer directSrv.Close()

	// Simulated HTTP proxy server.
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		_, _ = w.Write([]byte("via-proxy"))
	}))
	defer proxySrv.Close()

	var currentCfg atomic.Value
	currentCfg.Store(ProxyConfig{})

	var changes atomic.Int32
	var lastEvent ChangeEvent
	var evMu sync.Mutex

	tr, err := NewTransport(
		WithEnvOverride(false),
		WithOnChange(func(ev ChangeEvent) {
			evMu.Lock()
			lastEvent = ev
			evMu.Unlock()
			changes.Add(1)
		}),
	)
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	defer func() {
		if err := tr.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		// Second Close must be idempotent.
		if err := tr.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
	}()

	tr.readProxy = func() ProxyConfig {
		return currentCfg.Load().(ProxyConfig)
	}
	tr.Reset("init_test")

	client := &http.Client{Transport: tr}

	// 1. Direct mode.
	resp, err := client.Get(directSrv.URL)
	if err != nil {
		t.Fatalf("direct GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "direct-ok" {
		t.Fatalf("expected direct-ok, got %q", string(body))
	}

	// 2. Simulate OS switching to HTTP proxy mode.
	proxyReq, _ := http.NewRequest(http.MethodGet, proxySrv.URL, nil)
	host := proxyReq.URL.Hostname()
	port := 0
	if p := proxyReq.URL.Port(); p != "" {
		for _, ch := range p {
			port = port*10 + int(ch-'0')
		}
	}
	currentCfg.Store(ProxyConfig{
		HTTPEnabled: true,
		HTTPHost:    host,
		HTTPPort:    port,
	})
	tr.handleSystemChange([]string{"State:/Network/Global/Proxies"})

	resp, err = client.Get("http://example.invalid/test")
	if err != nil {
		t.Fatalf("proxied GET failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "via-proxy" {
		t.Fatalf("expected via-proxy, got %q", string(body))
	}
	if proxyHits.Load() != 1 {
		t.Fatalf("expected 1 proxy hit, got %d", proxyHits.Load())
	}

	evMu.Lock()
	ev := lastEvent
	evMu.Unlock()
	if ev.Reason != "system_change" || ev.CurrentProxy.HTTPPort != port || ev.Generation != tr.Generation() {
		t.Fatalf("unexpected change event: %+v", ev)
	}

	// 3. Simulate OS switching back to TUN (direct) mode.
	currentCfg.Store(ProxyConfig{})
	tr.handleSystemChange([]string{"State:/Network/Global/Proxies", "State:/Network/Global/IPv4"})

	resp, err = client.Get(directSrv.URL)
	if err != nil {
		t.Fatalf("post-switch direct GET failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "direct-ok" {
		t.Fatalf("expected direct-ok after switch back, got %q", string(body))
	}
}

func TestTransportConcurrentRoundTripAndReset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	tr, err := NewTransport(WithEnvOverride(false))
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	defer tr.Close()

	tr.readProxy = func() ProxyConfig { return ProxyConfig{} }
	tr.Reset("seed")

	client := &http.Client{Transport: tr}

	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				resp, err := client.Get(srv.URL)
				if err != nil {
					errs <- err
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr.Reset("concurrent_reset")
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent request failed: %v", err)
	}
}
