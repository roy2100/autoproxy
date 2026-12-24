//go:build darwin && cgo

package autoproxy

/*
#cgo LDFLAGS: -framework SystemConfiguration -framework CoreFoundation

#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <dispatch/dispatch.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

extern void goAutoproxyOnSCChange(uintptr_t handle, char *keys);

typedef struct {
	int http_enabled;
	char http_host[256];
	int http_port;

	int https_enabled;
	char https_host[256];
	int https_port;

	int socks_enabled;
	char socks_host[256];
	int socks_port;

	char *exceptions; // newline-delimited UTF-8 string; caller must free()
} autoproxy_sc_proxies_t;

static int dict_get_int(CFDictionaryRef dict, CFStringRef key) {
	if (!dict || !key) return 0;
	CFTypeRef val = CFDictionaryGetValue(dict, key);
	if (!val || CFGetTypeID(val) != CFNumberGetTypeID()) return 0;
	int out = 0;
	if (!CFNumberGetValue((CFNumberRef)val, kCFNumberIntType, &out)) return 0;
	return out;
}

static void dict_get_str(CFDictionaryRef dict, CFStringRef key, char *buf, size_t buf_len) {
	if (!buf || buf_len == 0) return;
	buf[0] = '\0';
	if (!dict || !key) return;
	CFTypeRef val = CFDictionaryGetValue(dict, key);
	if (!val || CFGetTypeID(val) != CFStringGetTypeID()) return;
	CFStringGetCString((CFStringRef)val, buf, (CFIndex)buf_len, kCFStringEncodingUTF8);
}

static char *dict_get_exceptions(CFDictionaryRef dict) {
	if (!dict) return NULL;
	CFTypeRef val = CFDictionaryGetValue(dict, kSCPropNetProxiesExceptionsList);
	if (!val || CFGetTypeID(val) != CFArrayGetTypeID()) return NULL;
	CFArrayRef arr = (CFArrayRef)val;
	CFIndex n = CFArrayGetCount(arr);
	if (n <= 0) return NULL;

	size_t cap = 256;
	size_t len = 0;
	char *out = (char *)malloc(cap);
	if (!out) return NULL;
	out[0] = '\0';

	char item[256];
	for (CFIndex i = 0; i < n; i++) {
		CFTypeRef elem = CFArrayGetValueAtIndex(arr, i);
		if (!elem || CFGetTypeID(elem) != CFStringGetTypeID()) continue;
		if (!CFStringGetCString((CFStringRef)elem, item, sizeof(item), kCFStringEncodingUTF8)) continue;
		size_t ilen = strlen(item);
		if (ilen == 0) continue;
		if (len + ilen + 2 > cap) {
			while (len + ilen + 2 > cap) cap *= 2;
			char *grown = (char *)realloc(out, cap);
			if (!grown) {
				free(out);
				return NULL;
			}
			out = grown;
		}
		if (len > 0) out[len++] = '\n';
		memcpy(out + len, item, ilen);
		len += ilen;
		out[len] = '\0';
	}
	return out;
}

static int autoproxy_read_proxies(autoproxy_sc_proxies_t *out) {
	if (!out) return -1;
	memset(out, 0, sizeof(*out));
	CFDictionaryRef dict = SCDynamicStoreCopyProxies(NULL);
	if (!dict) return -1;

	out->http_enabled = dict_get_int(dict, kSCPropNetProxiesHTTPEnable);
	dict_get_str(dict, kSCPropNetProxiesHTTPProxy, out->http_host, sizeof(out->http_host));
	out->http_port = dict_get_int(dict, kSCPropNetProxiesHTTPPort);

	out->https_enabled = dict_get_int(dict, kSCPropNetProxiesHTTPSEnable);
	dict_get_str(dict, kSCPropNetProxiesHTTPSProxy, out->https_host, sizeof(out->https_host));
	out->https_port = dict_get_int(dict, kSCPropNetProxiesHTTPSPort);

	out->socks_enabled = dict_get_int(dict, kSCPropNetProxiesSOCKSEnable);
	dict_get_str(dict, kSCPropNetProxiesSOCKSProxy, out->socks_host, sizeof(out->socks_host));
	out->socks_port = dict_get_int(dict, kSCPropNetProxiesSOCKSPort);

	out->exceptions = dict_get_exceptions(dict);

	CFRelease(dict);
	return 0;
}

static void autoproxy_sc_callback(SCDynamicStoreRef store, CFArrayRef changedKeys, void *info) {
	(void)store;
	char buf[512];
	size_t pos = 0;
	buf[0] = '\0';

	if (changedKeys) {
		CFIndex n = CFArrayGetCount(changedKeys);
		char item[128];
		for (CFIndex i = 0; i < n; i++) {
			CFTypeRef elem = CFArrayGetValueAtIndex(changedKeys, i);
			if (!elem || CFGetTypeID(elem) != CFStringGetTypeID()) continue;
			if (!CFStringGetCString((CFStringRef)elem, item, sizeof(item), kCFStringEncodingUTF8)) continue;
			size_t ilen = strlen(item);
			if (pos + ilen + 2 >= sizeof(buf)) break;
			if (pos > 0) buf[pos++] = ',';
			memcpy(buf + pos, item, ilen);
			pos += ilen;
			buf[pos] = '\0';
		}
	}
	goAutoproxyOnSCChange((uintptr_t)info, buf);
}

typedef struct {
	SCDynamicStoreRef store;
	dispatch_queue_t queue;
} autoproxy_watcher_t;

static void autoproxy_noop(void *ctx) {
	(void)ctx;
}

static autoproxy_watcher_t *autoproxy_watcher_start(uintptr_t handle) {
	SCDynamicStoreContext ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.info = (void *)handle;

	SCDynamicStoreRef store = SCDynamicStoreCreate(NULL, CFSTR("autoproxy"), autoproxy_sc_callback, &ctx);
	if (!store) return NULL;

	CFStringRef keys[4] = {
		CFSTR("State:/Network/Global/Proxies"),
		CFSTR("State:/Network/Global/IPv4"),
		CFSTR("State:/Network/Global/IPv6"),
		CFSTR("State:/Network/Global/DNS"),
	};
	CFArrayRef keyArray = CFArrayCreate(NULL, (const void **)keys, 4, &kCFTypeArrayCallBacks);
	if (!keyArray) {
		CFRelease(store);
		return NULL;
	}

	Boolean ok = SCDynamicStoreSetNotificationKeys(store, keyArray, NULL);
	CFRelease(keyArray);
	if (!ok) {
		CFRelease(store);
		return NULL;
	}

	dispatch_queue_t queue = dispatch_queue_create("com.roy2100.autoproxy.scdynamicstore", DISPATCH_QUEUE_SERIAL);
	if (!queue) {
		CFRelease(store);
		return NULL;
	}

	if (!SCDynamicStoreSetDispatchQueue(store, queue)) {
		dispatch_release(queue);
		CFRelease(store);
		return NULL;
	}

	autoproxy_watcher_t *w = (autoproxy_watcher_t *)malloc(sizeof(autoproxy_watcher_t));
	if (!w) {
		SCDynamicStoreSetDispatchQueue(store, NULL);
		dispatch_sync_f(queue, NULL, autoproxy_noop);
		dispatch_release(queue);
		CFRelease(store);
		return NULL;
	}
	w->store = store;
	w->queue = queue;
	return w;
}

static void autoproxy_watcher_stop(autoproxy_watcher_t *w) {
	if (!w) return;
	if (w->store) {
		SCDynamicStoreSetDispatchQueue(w->store, NULL);
	}
	if (w->queue) {
		// Drain any in-flight callback on the serial queue before releasing.
		dispatch_sync_f(w->queue, NULL, autoproxy_noop);
		dispatch_release(w->queue);
	}
	if (w->store) {
		CFRelease(w->store);
	}
	free(w);
}
*/
import "C"

import (
	"errors"
	"runtime/cgo"
	"strings"
	"sync"
	"time"
	"unsafe"
)

// ReadSystemProxy reads the current macOS SystemConfiguration proxy settings
// (equivalent to `scutil --proxy`).
func ReadSystemProxy() ProxyConfig {
	var raw C.autoproxy_sc_proxies_t
	if C.autoproxy_read_proxies(&raw) != 0 {
		return ProxyConfig{}
	}
	if raw.exceptions != nil {
		defer C.free(unsafe.Pointer(raw.exceptions))
	}

	cfg := ProxyConfig{
		HTTPEnabled:  raw.http_enabled != 0,
		HTTPHost:     C.GoString(&raw.http_host[0]),
		HTTPPort:     int(raw.http_port),
		HTTPSEnabled: raw.https_enabled != 0,
		HTTPSHost:    C.GoString(&raw.https_host[0]),
		HTTPSPort:    int(raw.https_port),
		SOCKSEnabled: raw.socks_enabled != 0,
		SOCKSHost:    C.GoString(&raw.socks_host[0]),
		SOCKSPort:    int(raw.socks_port),
	}
	if raw.exceptions != nil {
		joined := C.GoString(raw.exceptions)
		if joined != "" {
			cfg.Exceptions = strings.Split(joined, "\n")
		}
	}
	return cfg
}

type systemWatcher struct {
	mu          sync.Mutex
	closed      bool
	cWatcher    *C.autoproxy_watcher_t
	handle      cgo.Handle
	debounce    time.Duration
	onChange    func(keys []string)
	pendingKeys map[string]struct{}
	timer       *time.Timer
}

func startSystemWatcher(debounce time.Duration, onChange func(keys []string)) (*systemWatcher, error) {
	w := &systemWatcher{
		debounce:    debounce,
		onChange:    onChange,
		pendingKeys: make(map[string]struct{}),
	}
	w.handle = cgo.NewHandle(w)
	cw := C.autoproxy_watcher_start(C.uintptr_t(w.handle))
	if cw == nil {
		w.handle.Delete()
		return nil, errors.New("autoproxy: failed to start SCDynamicStore watcher")
	}
	w.cWatcher = cw
	return w, nil
}

//export goAutoproxyOnSCChange
func goAutoproxyOnSCChange(handle C.uintptr_t, keys *C.char) {
	w, ok := cgo.Handle(handle).Value().(*systemWatcher)
	if !ok || w == nil {
		return
	}
	raw := C.GoString(keys)
	w.enqueue(raw)
}

func (w *systemWatcher) enqueue(rawKeys string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	for _, k := range strings.Split(rawKeys, ",") {
		if s := strings.TrimSpace(k); s != "" {
			w.pendingKeys[s] = struct{}{}
		}
	}
	if w.debounce <= 0 {
		go w.flush()
		return
	}
	if w.timer != nil {
		w.timer.Reset(w.debounce)
		return
	}
	w.timer = time.AfterFunc(w.debounce, w.flush)
}

func (w *systemWatcher) flush() {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	keys := make([]string, 0, len(w.pendingKeys))
	for k := range w.pendingKeys {
		keys = append(keys, k)
	}
	clear(w.pendingKeys)
	w.timer = nil
	cb := w.onChange
	w.mu.Unlock()

	if cb != nil {
		cb(keys)
	}
}

func (w *systemWatcher) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
	cw := w.cWatcher
	w.cWatcher = nil
	h := w.handle
	w.mu.Unlock()

	if cw != nil {
		C.autoproxy_watcher_stop(cw)
	}
	h.Delete()
	return nil
}
