package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/roy2100/autoproxy"
)

func main() {
	targetURL := flag.String("url", "https://query2.finance.yahoo.com/v8/finance/chart/SPY?range=1d&interval=5m", "URL to probe periodically")
	interval := flag.Duration("interval", 5*time.Second, "Probe interval")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	tr, err := autoproxy.NewTransport(
		autoproxy.WithLogger(logger),
		autoproxy.WithOnChange(func(ev autoproxy.ChangeEvent) {
			fmt.Printf(">>> NETWORK/PROXY CHANGED: keys=%v prev=%s curr=%s gen=%d\n",
				ev.Keys, ev.PreviousProxy.Summary(), ev.CurrentProxy.Summary(), ev.Generation)
		}),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init autoproxy failed: %v\n", err)
		os.Exit(1)
	}
	defer tr.Close()

	client := &http.Client{
		Transport: tr,
		Timeout:   15 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	probe := func() {
		started := time.Now()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, *targetURL, nil)
		if err != nil {
			fmt.Printf("request error: %v\n", err)
			return
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; autoproxy-demo/1.0)")
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("[%s] FAIL (%dms) proxy=%s gen=%d err=%v\n",
				time.Now().Format("15:04:05"), time.Since(started).Milliseconds(), tr.ProxyConfig().Summary(), tr.Generation(), err)
			return
		}
		n, _ := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		fmt.Printf("[%s] HTTP %d (%d bytes, %dms) proxy=%s gen=%d\n",
			time.Now().Format("15:04:05"), resp.StatusCode, n, time.Since(started).Milliseconds(), tr.ProxyConfig().Summary(), tr.Generation())
	}

	fmt.Printf("Probing %s every %s (toggle TUN / System Proxy to test)...\n", *targetURL, *interval)
	probe()

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			probe()
		}
	}
}
