package waf

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/scrypt"
)

type powKind int

const (
	powSHA256 powKind = iota
	powScrypt
	powBandwidth
)

type challengeSpec struct {
	kind     powKind
	endpoint string
}

// challengeTable maps everything AWS has called the challenge so far. The long
// h-prefixed names are obfuscated algorithm identifiers that show up instead of
// the friendly labels on newer distributions.
var challengeTable = map[string]challengeSpec{
	"SHA256":           {kind: powSHA256, endpoint: "verify"},
	"HashcashScrypt":   {kind: powScrypt, endpoint: "verify"},
	"NetworkBandwidth": {kind: powBandwidth, endpoint: "mp_verify"},

	"h72f957df656e80ba55f5d8ce2e8c7ccb59687dba3bfb273d54b08a261b2f3002": {kind: powScrypt, endpoint: "verify"},
	"h7b0c470f0cfe3a80a9e26526ad185f484f6817d0832712a4a37a908786a6a67f": {kind: powSHA256, endpoint: "verify"},
	"ha9faaffd31b4d5ede2a2e19d2d7fd525f66fee61911511960dcbb52d3c48ce25": {kind: powBandwidth, endpoint: "mp_verify"},
}

const (
	maxIterations = 100_000_000
	maxScryptN    = 32768
	scryptKeyLen  = 16 // 128 bits, matching crypto.scrypt(..., 16) in challenge.js
	scryptR       = 8
	scryptP       = 1
)

func lookupChallenge(ctype string) (challengeSpec, error) {
	if ctype == "" {
		// Old pages omit challenge_type entirely; SHA-256 is the default.
		return challengeTable["SHA256"], nil
	}
	spec, ok := challengeTable[ctype]
	if !ok {
		return challengeSpec{}, fmt.Errorf("%w: %q", ErrUnsupportedPoW, ctype)
	}
	return spec, nil
}

// leadingZeroBits is the difficulty test: the digest must start with diff zero
// bits. It is the same test challenge.js runs, bit for bit.
func leadingZeroBits(sum []byte) int {
	n := 0
	for _, b := range sum {
		if b == 0 {
			n += 8
			continue
		}
		for i := 7; i >= 0; i-- {
			if b&(1<<uint(i)) == 0 {
				n++
			} else {
				return n
			}
		}
		break
	}
	return n
}

// powWorkers keeps scrypt from allocating an unreasonable amount of memory:
// every worker holds N*128*r bytes while it runs.
func powWorkers(kind powKind, requested int) int {
	if requested < 1 {
		requested = runtime.NumCPU()
	}
	if kind == powScrypt && requested > 4 {
		requested = 4
	}
	if requested > 32 {
		requested = 32
	}
	return requested
}

// solveSHA256 walks the counter space from several goroutines. The first
// nonce that satisfies the difficulty wins; there is no requirement for the
// smallest one.
func solveSHA256(ctx context.Context, input, sum string, diff, workers, limit int) (string, error) {
	if diff < 0 || diff > 256 {
		return "", fmt.Errorf("waf: sha256 difficulty %d is outside 0..256", diff)
	}
	if workers < 1 {
		workers = 1
	}
	if limit <= 0 {
		limit = maxIterations
	}

	base := input + sum
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan int, 1)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(start int) {
			defer wg.Done()
			for i := start; i < limit; i += workers {
				if i&0x3ff == 0 {
					select {
					case <-ctx.Done():
						return
					default:
					}
				}
				d := sha256.Sum256([]byte(base + strconv.Itoa(i)))
				if leadingZeroBits(d[:]) >= diff {
					select {
					case results <- i:
					default:
					}
					return
				}
			}
		}(w)
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	for n := range results {
		cancel()
		return strconv.Itoa(n), nil
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("waf: sha256 cancelled: %w", err)
	}
	return "", fmt.Errorf("waf: no sha256 solution in %d iterations", limit)
}

// solveScrypt is the HashcashScrypt variant: scrypt with N from the challenge,
// r=8, p=1 and a 16 byte derived key.
func solveScrypt(ctx context.Context, input, sum string, diff, n, workers, limit int) (string, error) {
	if diff < 0 || diff > scryptKeyLen*8 {
		return "", fmt.Errorf("waf: scrypt difficulty %d is outside 0..%d", diff, scryptKeyLen*8)
	}
	if n < 2 || n > maxScryptN || n&(n-1) != 0 {
		return "", fmt.Errorf("waf: scrypt cost %d is not a power of two in 2..%d", n, maxScryptN)
	}
	if workers < 1 {
		workers = 1
	}
	if limit <= 0 {
		limit = maxIterations
	}

	base := input + sum
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		found atomic.Int64
		fail  atomic.Value // error
		wg    sync.WaitGroup
	)
	found.Store(-1)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(start int) {
			defer wg.Done()
			for i := start; i < limit; i += workers {
				if found.Load() >= 0 {
					return
				}
				if i&0x3f == 0 {
					select {
					case <-ctx.Done():
						return
					default:
					}
				}
				key, err := scrypt.Key([]byte(base+strconv.Itoa(i)), []byte(sum), n, scryptR, scryptP, scryptKeyLen)
				if err != nil {
					fail.Store(err)
					return
				}
				if leadingZeroBits(key) >= diff {
					if found.CompareAndSwap(-1, int64(i)) {
						cancel()
					}
					return
				}
			}
		}(w)
	}
	wg.Wait()

	if v := found.Load(); v >= 0 {
		return strconv.FormatInt(v, 10), nil
	}
	if err, ok := fail.Load().(error); ok && err != nil {
		return "", fmt.Errorf("waf: scrypt: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("waf: scrypt cancelled: %w", err)
	}
	return "", fmt.Errorf("waf: no scrypt solution in %d iterations", limit)
}

// bandwidthSizes maps the NetworkBandwidth difficulty to the number of bytes
// the answer has to carry. Anything unknown falls back to 1 KiB.
var bandwidthSizes = map[int]int{
	1: 1024,
	2: 10240,
	3: 102400,
	4: 1048576,
	5: 10485760,
}

func bandwidthSolution(difficulty int) string {
	size, ok := bandwidthSizes[difficulty]
	if !ok {
		size = 1024
	}
	return base64.StdEncoding.EncodeToString(make([]byte, size))
}
