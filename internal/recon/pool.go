package recon

import (
	"context"
	"errors"
	"net"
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
	forEachPaced(ctx, n, workers, qps, nil, fn)
}

// forEachPaced is forEach with an optional pacer that throttles starts while DNS timeouts pile up.
// With a nil pacer, or one that never saw a timeout burst, it behaves exactly like forEach.
func forEachPaced(ctx context.Context, n, workers, qps int, pc *pacer, fn func(ctx context.Context, i int)) {
	if pc != nil {
		pc.workers = min(max(workers, 1), maxWorkers)
	}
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
		if pc != nil && !pc.acquire(ctx, qps) {
			break loop
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			if pc != nil {
				pc.release()
			}
			break loop
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			if pc != nil {
				defer pc.release()
			}
			fn(ctx, i)
		}(i)
	}
	wg.Wait()
}

// Known limit: heuristic AIMD thresholds (window of 50 answers, 30% timeouts, halve; +0.1 per 10 clean
// answers; never below 10% of the pace); tune if real VPN/NAT scans disagree.
const (
	pacerWindow   = 50
	pacerBadRatio = 0.3
	pacerMinRate  = 0.1
	pacerStep     = 0.1
	pacerGoodRun  = 10
)

// pacer lowers the start rate and concurrency of DNS work when many recent queries time out
// (multiplicative decrease) and gives it back gradually when they stop (additive increase).
// At rate 1 it adds no wait and no limit beyond the pool's own.
type pacer struct {
	mu       sync.Mutex
	win      [pacerWindow]bool // ring of recent outcomes, true = timeout
	seen     int
	timeouts int
	good     int // consecutive clean answers since the last change
	rate     float64
	inflight int
	workers  int
	wake     chan struct{}
}

func newPacer() *pacer { return &pacer{rate: 1, wake: make(chan struct{}, 1)} }

func isNetTimeout(err error) bool {
	var ne net.Error
	return err != nil && (errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout())
}

// observe records one answer; a cancelled scan says nothing about the network.
func (p *pacer) observe(ctx context.Context, err error) {
	if p == nil || ctx.Err() != nil {
		return
	}
	to := isNetTimeout(err)
	p.mu.Lock()
	slot := p.seen % pacerWindow
	if p.seen >= pacerWindow && p.win[slot] {
		p.timeouts--
	}
	p.win[slot] = to
	if to {
		p.timeouts++
		p.good = 0
	} else {
		p.good++
	}
	p.seen++
	n := min(p.seen, pacerWindow)
	switch {
	case n >= pacerWindow && float64(p.timeouts) > pacerBadRatio*float64(n):
		p.rate = max(pacerMinRate, p.rate/2)
		p.seen, p.timeouts, p.good = 0, 0, 0 // judge the new pace on fresh answers
	case !to && p.good >= pacerGoodRun && p.rate < 1:
		p.rate = min(1, p.rate+pacerStep)
		p.good = 0
	}
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *pacer) release() {
	p.mu.Lock()
	p.inflight--
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// acquire waits for a free slot under the current rate, spaced by the slowed interval; false when ctx ends.
func (p *pacer) acquire(ctx context.Context, qps int) bool {
	for {
		p.mu.Lock()
		rate := p.rate
		limit := max(1, int(float64(p.workers)*rate+0.5))
		if p.inflight < limit {
			p.inflight++
			p.mu.Unlock()
			break
		}
		p.mu.Unlock()
		select {
		case <-p.wake:
		case <-ctx.Done():
			return false
		}
	}
	p.mu.Lock()
	rate := p.rate
	p.mu.Unlock()
	if rate < 1 && qps > 0 {
		// the pool's ticker already spaces by 1/qps; add the rest of 1/(qps*rate)
		extra := time.Duration(float64(time.Second/time.Duration(min(qps, maxQPS))) * (1/rate - 1))
		t := time.NewTimer(extra)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			p.release()
			return false
		}
	}
	return true
}
