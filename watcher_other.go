//go:build !darwin || !cgo

package autoproxy

import "time"

// ReadSystemProxy returns an empty ProxyConfig on non-macOS (or non-CGO) builds.
// Environment variable overrides (HTTPS_PROXY / HTTP_PROXY / ALL_PROXY) still apply.
func ReadSystemProxy() ProxyConfig {
	return ProxyConfig{}
}

type systemWatcher struct{}

func startSystemWatcher(_ time.Duration, _ func(keys []string)) (*systemWatcher, error) {
	return &systemWatcher{}, nil
}

func (w *systemWatcher) Close() error {
	return nil
}
