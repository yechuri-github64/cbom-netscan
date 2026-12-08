// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strings"
	"testing"
)

// TestSLHDSAEntries derives each SLH-DSA entry of the pqc rule set from its
// parameter set, so a wrong OID, name or category fails here (the pinned hash
// only proves the file did not change). NIST registered the 12 pure sets as
// 2.16.840.1.101.3.4.3.20–.31 and the 12 pre-hash (HashSLH-DSA) sets as
// .35–.46, each in the order SHA2-128s, 128f, 192s, 192f, 256s, 256f, then
// SHAKE; .32–.34 are HashML-DSA. The category follows n (FIPS 205 Table 2):
// 128 → 1, 192 → 3, 256 → 5. The pre-hash function is SHA-256 for SHA2-128,
// SHA-512 for SHA2-192 and SHA2-256, SHAKE128 for SHAKE-128 and SHAKE256 for
// SHAKE-192 and SHAKE-256.
func TestSLHDSAEntries(t *testing.T) {
	rs, err := Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		name     string
		category int
	}{}
	i := 0
	for _, family := range []string{"SHA2", "SHAKE"} {
		for _, size := range []int{128, 192, 256} {
			for _, speed := range []string{"s", "f"} {
				set := fmt.Sprintf("%s-%d%s", family, size, speed)
				cat := map[int]int{128: 1, 192: 3, 256: 5}[size]
				hash := map[string]string{"SHA2-128": "SHA256", "SHA2-192": "SHA512", "SHA2-256": "SHA512",
					"SHAKE-128": "SHAKE128", "SHAKE-192": "SHAKE256", "SHAKE-256": "SHAKE256"}[fmt.Sprintf("%s-%d", family, size)]
				want[fmt.Sprintf("2.16.840.1.101.3.4.3.%d", 20+i)] = struct {
					name     string
					category int
				}{"SLH-DSA-" + set, cat}
				want[fmt.Sprintf("2.16.840.1.101.3.4.3.%d", 35+i)] = struct {
					name     string
					category int
				}{"HashSLH-DSA-" + set + "-with-" + hash, cat}
				i++
			}
		}
	}
	seen := map[string]bool{}
	for _, s := range rs.PQC.Signatures {
		if !strings.Contains(s.Name, "SLH-DSA") {
			continue
		}
		w, ok := want[s.OID]
		switch {
		case !ok:
			t.Errorf("%s has OID %s, which is not an SLH-DSA OID", s.Name, s.OID)
		case s.Name != w.name || s.Category != w.category:
			t.Errorf("%s: %s, category %d; want %s, category %d", s.OID, s.Name, s.Category, w.name, w.category)
		case s.Standard != "FIPS 205":
			t.Errorf("%s: standard %q, want FIPS 205", s.Name, s.Standard)
		}
		if seen[s.OID] {
			t.Errorf("%s appears twice", s.OID)
		}
		seen[s.OID] = true
	}
	if len(seen) != len(want) {
		t.Errorf("%d SLH-DSA entries, want %d", len(seen), len(want))
	}
	// Neighbouring OIDs are not SLH-DSA: HashML-DSA (.32–.34, not counted
	// yet) and the next free arc.
	for _, n := range []int{32, 33, 34, 47} {
		oid := fmt.Sprintf("2.16.840.1.101.3.4.3.%d", n)
		if s, ok := rs.PQC.Signature(oid, ""); ok {
			t.Errorf("%s is in the rule set as %s", oid, s.Name)
		}
	}
}
