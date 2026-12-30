// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package certinfo

import (
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// TestPQNamesMatchRules: every ML-DSA and SLH-DSA OID the certificate
// extractor names is in the pqc rule set with the same name and category, so
// a key it reads is judged post-quantum by assess, not left unknown.
func TestPQNamesMatchRules(t *testing.T) {
	rs, err := rules.Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	check := func(family string, n int, table map[string]struct {
		name, psi string
		level     int
	}) {
		if len(table) != n {
			t.Errorf("%s: the extractor names %d parameter sets, want %d", family, len(table), n)
		}
		for oid, p := range table {
			s, ok := rs.PQC.Signature(oid, "")
			switch {
			case !ok:
				t.Errorf("%s %s (%s) is not in the pqc rule set", family, oid, p.name)
			case s.Name != p.name || s.Category != p.level:
				t.Errorf("%s %s: extractor %s, category %d; rule set %s, category %d", family, oid, p.name, p.level, s.Name, s.Category)
			}
		}
	}
	check("ML-DSA", 3, mlDSA)
	check("SLH-DSA", 24, slhDSA)
}
