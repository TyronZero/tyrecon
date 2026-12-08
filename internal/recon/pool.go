package recon

import (
	"context"
	"sync"
	"time"
)

const (
	maxWorkers = 64
	maxQPS     = 200
)

// forEach runs fn(i) for i in [0,n) with at most workers goroutines and, when
// qps > 0, at most qps starts per second. It stops starting new work once ctx
// is done and returns after the running calls finish. Both limits have hard caps.
func forEach(ctx context.Context, n, workers, qps int, fn func(ctx context.Context, i int)) {
	workers = min(max(workers, 1), maxWorkers)
	var tick <-chan time.Time
	if qps > 0 {
		t := time.NewTicker(time.Second / time.Duration(min(qps, maxQPS)))
		defer t.Stop()
		tick = t.C
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
loop:
	for i := 0; i < n; i++ {
		if tick != nil {
			select {
			case <-tick:
			case <-ctx.Done():
				break loop
			}
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(ctx, i)
		}(i)
	}
	wg.Wait()
}
