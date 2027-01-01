// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
)

// The summary line counts other-pq on its own: its post-quantum part is not
// a NIST standard, so it neither can use nor requires NIST post-quantum key
// exchange.
func TestSummaryCounts(t *testing.T) {
	ps := func(verdicts ...string) []assess.ProtocolResult {
		var out []assess.ProtocolResult
		for _, v := range verdicts {
			out = append(out, assess.ProtocolResult{KeyExchange: assess.KexResult{Verdict: v}})
		}
		return out
	}
	for _, c := range []struct {
		in   []assess.ProtocolResult
		want string
	}{
		{ps("hybrid", "pq-optional", "classical"), "2 of 3 protocols can use post-quantum key exchange; 1 requires it."},
		{ps("other-pq", "classical"), "0 of 2 protocols can use post-quantum key exchange; none requires it. 1 more uses post-quantum key exchange that is not a NIST standard."},
		{ps("other-pq", "other-pq", "pq", "unknown"), "1 of 4 protocols can use post-quantum key exchange; 1 requires it. 2 more use post-quantum key exchange that is not a NIST standard. 1 is unknown."},
		{ps("unencrypted", "hybrid", "encryption-optional", "unknown"), "1 of 4 protocols can use post-quantum key exchange; 1 requires it. 1 is not encrypted. 1 can run without encryption. 1 is unknown."},
		{ps("unencrypted", "unencrypted", "encryption-optional", "encryption-optional"), "0 of 4 protocols can use post-quantum key exchange; none requires it. 2 are not encrypted. 2 can run without encryption."},
	} {
		if got := summary(c.in); got != c.want {
			t.Errorf("summary = %q, want %q", got, c.want)
		}
	}
}
