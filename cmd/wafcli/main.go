package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/BossSHooTeR/aws-waf-full-reverse/waf"
)

var version = "dev"

func main() {
	var (
		page     = flag.String("url", "", "protected page URL (required unless -devices or -version)")
		proxy    = flag.String("proxy", os.Getenv("WAF_PROXY"), "proxy: url, host:port, host:port:user:pass or socks5://")
		profile  = flag.String("profile", "windows-chrome", "device profile")
		chal     = flag.String("chal", "", "challenge base URL (skips discovery)")
		domain   = flag.String("domain", "", "cookie domain override")
		rounds   = flag.Int("rounds", 2, "verify rounds")
		workers  = flag.Int("workers", 0, "PoW goroutines (0 = auto)")
		timeout  = flag.Duration("timeout", 25*time.Second, "per-request timeout")
		retries  = flag.Int("retries", 3, "extra verify attempts on retryable statuses, -1 disables")
		ivPolicy = flag.String("iv", "auto", "nonce policy: auto, random or goku")
		asJSON   = flag.Bool("json", false, "print the full result as JSON")
		outPath  = flag.String("out", "", "write the token to a file")
		quiet    = flag.Bool("quiet", false, "suppress progress output")
		list     = flag.Bool("devices", false, "list device profiles and exit")
		showVer  = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *showVer {
		fmt.Printf("wafcli %s, %s\nchannel: %s\n", version, waf.AuthorURL, waf.ChannelURL)
		return
	}
	if *list {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(waf.Profiles())
		return
	}
	if strings.TrimSpace(*page) == "" {
		fmt.Fprintln(os.Stderr, "wafcli: -url is required (or use -devices / -version)")
		flag.Usage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logf := func(format string, args ...any) {
		if !*quiet {
			fmt.Fprintf(os.Stderr, "[waf] "+format+"\n", args...)
		}
	}

	solver, err := waf.NewSolver(waf.Options{
		Profile:      *profile,
		Proxy:        *proxy,
		Timeout:      *timeout,
		Rounds:       *rounds,
		Workers:      *workers,
		MaxRetries:   *retries,
		ChallengeURL: *chal,
		Domain:       *domain,
		IVPolicy:     *ivPolicy,
		Logf:         logf,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "wafcli:", err)
		os.Exit(1)
	}

	res, err := solver.Solve(ctx, *page)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wafcli:", err)
		os.Exit(1)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Println(res.Token)
		if !*quiet {
			fmt.Fprintf(os.Stderr, "[waf] token %d chars, domain %s, profile %s, %d round(s), %d attempt(s), %dms\n",
				len(res.Token), res.Domain, res.Profile, res.Rounds, res.Attempts, res.ElapsedMS)
		}
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, []byte(res.Token+"\n"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "wafcli: write token:", err)
			os.Exit(1)
		}
	}
}
