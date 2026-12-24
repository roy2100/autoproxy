package autoproxy

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// ProxyConfig is a point-in-time snapshot of the OS proxy configuration.
type ProxyConfig struct {
	HTTPEnabled  bool
	HTTPHost     string
	HTTPPort     int
	HTTPSEnabled bool
	HTTPSHost    string
	HTTPSPort    int
	SOCKSEnabled bool
	SOCKSHost    string
	SOCKSPort    int
	Exceptions   []string
}

// Equal reports whether two ProxyConfig snapshots are functionally identical.
func (c ProxyConfig) Equal(other ProxyConfig) bool {
	if c.HTTPEnabled != other.HTTPEnabled ||
		c.HTTPHost != other.HTTPHost ||
		c.HTTPPort != other.HTTPPort ||
		c.HTTPSEnabled != other.HTTPSEnabled ||
		c.HTTPSHost != other.HTTPSHost ||
		c.HTTPSPort != other.HTTPSPort ||
		c.SOCKSEnabled != other.SOCKSEnabled ||
		c.SOCKSHost != other.SOCKSHost ||
		c.SOCKSPort != other.SOCKSPort ||
		len(c.Exceptions) != len(other.Exceptions) {
		return false
	}
	for i := range c.Exceptions {
		if c.Exceptions[i] != other.Exceptions[i] {
			return false
		}
	}
	return true
}

// Summary returns a concise human-readable description of the active proxy mode.
func (c ProxyConfig) Summary() string {
	var parts []string
	if c.HTTPSEnabled && c.HTTPSHost != "" && c.HTTPSPort > 0 {
		parts = append(parts, fmt.Sprintf("https=%s:%d", c.HTTPSHost, c.HTTPSPort))
	}
	if c.HTTPEnabled && c.HTTPHost != "" && c.HTTPPort > 0 {
		parts = append(parts, fmt.Sprintf("http=%s:%d", c.HTTPHost, c.HTTPPort))
	}
	if c.SOCKSEnabled && c.SOCKSHost != "" && c.SOCKSPort > 0 {
		parts = append(parts, fmt.Sprintf("socks5=%s:%d", c.SOCKSHost, c.SOCKSPort))
	}
	if len(parts) == 0 {
		return "direct"
	}
	return strings.Join(parts, ",")
}

// Resolve returns the proxy URL for req according to this snapshot.
// Returning (nil, nil) indicates a direct connection (e.g. TUN mode or bypassed host).
func (c ProxyConfig) Resolve(req *http.Request) (*url.URL, error) {
	if req == nil || req.URL == nil {
		return nil, nil
	}
	host := req.URL.Hostname()
	if host == "" {
		return nil, nil
	}
	if matchesExceptions(host, c.Exceptions) {
		return nil, nil
	}

	scheme := strings.ToLower(req.URL.Scheme)
	switch scheme {
	case "https":
		if c.HTTPSEnabled && c.HTTPSHost != "" && c.HTTPSPort > 0 {
			return buildProxyURL("http", c.HTTPSHost, c.HTTPSPort), nil
		}
		if c.SOCKSEnabled && c.SOCKSHost != "" && c.SOCKSPort > 0 {
			return buildProxyURL("socks5", c.SOCKSHost, c.SOCKSPort), nil
		}
	case "http":
		if c.HTTPEnabled && c.HTTPHost != "" && c.HTTPPort > 0 {
			return buildProxyURL("http", c.HTTPHost, c.HTTPPort), nil
		}
		if c.SOCKSEnabled && c.SOCKSHost != "" && c.SOCKSPort > 0 {
			return buildProxyURL("socks5", c.SOCKSHost, c.SOCKSPort), nil
		}
	default:
		if c.SOCKSEnabled && c.SOCKSHost != "" && c.SOCKSPort > 0 {
			return buildProxyURL("socks5", c.SOCKSHost, c.SOCKSPort), nil
		}
	}
	return nil, nil
}

func buildProxyURL(scheme, host string, port int) *url.URL {
	return &url.URL{
		Scheme: scheme,
		Host:   net.JoinHostPort(host, strconv.Itoa(port)),
	}
}

// resolveEnvProxy dynamically checks standard proxy environment variables
// without http.ProxyFromEnvironment's sync.Once caching.
// Returns (url, true, err) if an env proxy applies, or (nil, false, nil) if none is set.
func resolveEnvProxy(req *http.Request) (*url.URL, bool, error) {
	if req == nil || req.URL == nil {
		return nil, false, nil
	}

	scheme := strings.ToLower(req.URL.Scheme)
	var raw string
	switch scheme {
	case "https":
		raw = firstEnv("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")
	case "http":
		raw = firstEnv("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
	default:
		raw = firstEnv("ALL_PROXY", "all_proxy")
	}
	if raw == "" {
		return nil, false, nil
	}

	noProxy := firstEnv("NO_PROXY", "no_proxy")
	if noProxy != "" {
		var rules []string
		for _, part := range strings.Split(noProxy, ",") {
			if s := strings.TrimSpace(part); s != "" {
				rules = append(rules, s)
			}
		}
		if matchesExceptions(req.URL.Hostname(), rules) {
			return nil, true, nil
		}
	}

	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, true, fmt.Errorf("autoproxy: invalid env proxy %q: %w", raw, err)
	}
	return u, true, nil
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// matchesExceptions evaluates macOS SystemConfiguration ExceptionsList and NO_PROXY rules.
// Supported patterns:
//   - "*" (bypass all)
//   - "<local>" (simple hostnames without dots)
//   - exact host or IP ("localhost", "127.0.0.1", "::1")
//   - wildcard/suffix domain ("*.local", ".example.com", "example.com")
//   - CIDR including macOS shorthand ("192.168.0.0/16", "169.254/16", "10/8")
func matchesExceptions(host string, rules []string) bool {
	if host == "" || len(rules) == 0 {
		return false
	}
	normHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	ip := net.ParseIP(normHost)

	for _, raw := range rules {
		rule := strings.ToLower(strings.TrimSpace(raw))
		if rule == "" {
			continue
		}
		if rule == "*" {
			return true
		}
		if rule == "<local>" {
			if ip == nil && !strings.Contains(normHost, ".") {
				return true
			}
			continue
		}
		if strings.Contains(rule, "/") {
			if ip != nil {
				if cidr := parseCIDR(rule); cidr != nil && cidr.Contains(ip) {
					return true
				}
			}
			continue
		}
		// Strip optional :port in NO_PROXY / exception entries (except bare IPv6).
		if h, _, err := net.SplitHostPort(rule); err == nil {
			rule = h
		}
		rule = strings.TrimSuffix(rule, ".")
		if rule == "" {
			continue
		}
		if rule == normHost {
			return true
		}
		if strings.HasPrefix(rule, "*.") {
			suffix := rule[1:] // ".local"
			if strings.HasSuffix(normHost, suffix) {
				return true
			}
			continue
		}
		if strings.HasPrefix(rule, ".") {
			if strings.HasSuffix(normHost, rule) || normHost == rule[1:] {
				return true
			}
			continue
		}
		// Standard NO_PROXY domain suffix match (e.g. "example.com" matches "api.example.com").
		if ip == nil && strings.HasSuffix(normHost, "."+rule) {
			return true
		}
	}
	return false
}

// parseCIDR parses standard CIDR notation as well as macOS shorthand IPv4 CIDRs
// such as "169.254/16" or "10/8".
func parseCIDR(s string) *net.IPNet {
	if _, ipnet, err := net.ParseCIDR(s); err == nil {
		return ipnet
	}
	addr, mask, ok := strings.Cut(s, "/")
	if !ok || strings.Contains(addr, ":") {
		return nil
	}
	octets := strings.Split(addr, ".")
	if len(octets) == 0 || len(octets) >= 4 {
		return nil
	}
	for len(octets) < 4 {
		octets = append(octets, "0")
	}
	expanded := strings.Join(octets, ".") + "/" + mask
	_, ipnet, err := net.ParseCIDR(expanded)
	if err != nil {
		return nil
	}
	return ipnet
}
