package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/BossSHooTeR/aws-waf-full-reverse/api"
	"github.com/BossSHooTeR/aws-waf-full-reverse/waf"
)

// version is overridden with -ldflags "-X main.version=..." in releases.
var version = "dev"

func main() {
	defaultAddr := env("WAF_ADDR", "127.0.0.1:8090")

	addr := flag.String("addr", defaultAddr, "listen address")
	apiKey := flag.String("api-key", os.Getenv("WAF_API_KEY"), "require x-api-key on /solve and /token (empty disables)")
	proxy := flag.String("proxy", os.Getenv("WAF_PROXY"), "default proxy for every solve")
	timeout := flag.Duration("timeout", envDuration("WAF_TIMEOUT", 25*time.Second), "per-request HTTP timeout")
	rounds := flag.Int("rounds", envInt("WAF_ROUNDS", 2), "verify rounds per solve")
	workers := flag.Int("workers", envInt("WAF_WORKERS", 0), "PoW goroutines (0 = auto)")
	poolTTL := flag.Duration("pool-ttl", envDuration("WAF_POOL_TTL", 5*time.Minute), "token reuse window")
	maxInflight := flag.Int("max-inflight", envInt("WAF_MAX_INFLIGHT", 32), "concurrent solves")
	flag.Parse()

	cfg := api.Config{
		Addr:        *addr,
		APIKey:      *apiKey,
		Proxy:       *proxy,
		Timeout:     *timeout,
		Rounds:      *rounds,
		Workers:     *workers,
		PoolTTL:     *poolTTL,
		MaxInflight: *maxInflight,
		Version:     version,
	}
	srv := api.New(cfg)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Printf("aws-waf-full-reverse %s", version)
	log.Printf("author %s | channel %s", waf.AuthorURL, waf.ChannelURL)
	if err := srv.ListenAndServe(ctx); err != nil {
		log.Fatalf("server: %v", err)
	}
	log.Print("stopped")
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
		if n, err := strconv.Atoi(v); err == nil {
			return time.Duration(n) * time.Second
		}
	}
	return def
}
