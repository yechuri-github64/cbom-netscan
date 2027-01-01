// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package growth is for tests that work grows evenly with its size. Code that
// goes through a list again for each of its items does not: a crafted file of a
// few MB could keep it busy for hours.
package growth

import (
	"math"
	"runtime"
	"testing"
	"time"
)

// Linear fails t when the work on 4n items takes more than nine times as long
// as the work on n. About four times is even, and sixteen is quadratic. prepare
// returns the work on a number of items, which must be repeatable; only the
// work is measured. The sizes take turns for three rounds and the fastest time
// of each counts, so that other load on the machine does not decide.
func Linear(t testing.TB, n int, prepare func(n int) (work func())) {
	t.Helper()
	work := []func(){prepare(n), prepare(4 * n)}
	best := []time.Duration{math.MaxInt64, math.MaxInt64}
	for range 3 {
		for i := range work {
			runtime.GC()
			start := time.Now()
			work[i]()
			best[i] = min(best[i], time.Since(start))
		}
	}
	ratio := float64(best[1]) / float64(best[0])
	t.Logf("%d items in %v, %d in %v: ratio %.1f", n, best[0], 4*n, best[1], ratio)
	if ratio > 9 {
		t.Errorf("four times the items take %.1f times as long, want about 4", ratio)
	}
}
