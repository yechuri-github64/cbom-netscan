// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package algo

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// TestCatalogueHasModes checks MAPPING.md's Mode row: every block cipher and
// every AEAD cipher with a mode of operation records it. ChaCha20-Poly1305 is
// the one cipher a mode does not apply to.
func TestCatalogueHasModes(t *testing.T) {
	for name, d := range catalogue {
		switch {
		case d.alg.Primitive == "":
			t.Errorf("%s has no primitive", name)
		case d.alg.Primitive == "block-cipher" && d.alg.Mode == "":
			t.Errorf("%s is a block cipher without a mode", name)
		case d.alg.Primitive == "ae" && d.alg.Mode == "" && !strings.HasPrefix(name, "ChaCha20-Poly1305"):
			t.Errorf("%s is an AEAD cipher without a mode", name)
		}
	}
}

// TestCatalogueParts checks that every combiner names a post-quantum KEM and
// then a classical key agreement, that both are defined, and that nothing else
// has parts.
func TestCatalogueParts(t *testing.T) {
	for name, d := range catalogue {
		if d.alg.Primitive != "combiner" {
			if len(d.parts) > 0 {
				t.Errorf("%s is no combiner but has parts", name)
			}
			continue
		}
		if len(d.parts) != 2 || Primitive(d.parts[0]) != "kem" || Primitive(d.parts[1]) != "key-agree" {
			t.Errorf("%s combines %v, want a KEM and a key agreement", name, d.parts)
		}
	}
}

// TestCatalogueTLSGroups checks that a hybrid TLS group is made of the two
// parts its name says.
func TestCatalogueTLSGroups(t *testing.T) {
	curves := map[string]string{
		"X25519": "X25519", "X448": "X448",
		"SecP256r1": "ECP-256", "SecP384r1": "ECP-384", "SecP521r1": "ECP-521",
	}
	name := regexp.MustCompile(`^(X25519|X448|SecP\d+r1)(MLKEM|Kyber)(\d+)$`)
	found := 0
	for group := range catalogue {
		m := name.FindStringSubmatch(group)
		if m == nil {
			continue
		}
		found++
		kem := map[string]string{"MLKEM": "ML-KEM-", "Kyber": "KYBER-"}[m[2]] + m[3]
		if got, want := Parts(group), []string{kem, curves[m[1]]}; !slices.Equal(got, want) {
			t.Errorf("%s combines %v, want %v", group, got, want)
		}
	}
	if found != 15 {
		t.Errorf("%d hybrid TLS groups, want 15", found)
	}
}

// TestCatalogueNISTLevels checks that only the KEMs of FIPS 203 have a NIST
// category.
func TestCatalogueNISTLevels(t *testing.T) {
	want := map[string]int{"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5}
	for name, d := range catalogue {
		level, standard := want[name]
		switch got := d.alg.NISTQuantumLevel; {
		case standard && (got == nil || *got != level):
			t.Errorf("%s has NIST category %v, want %d", name, got, level)
		case !standard && got != nil:
			t.Errorf("%s has NIST category %d, want none", name, *got)
		}
	}
}

func TestComponent(t *testing.T) {
	a := Component("ML-KEM-768")
	if a.Type != model.AssetTypeAlgorithm || a.ID != model.BOMRef(model.AssetTypeAlgorithm, "ML-KEM-768") || a.OID == "" ||
		a.Alg.Primitive != "kem" || len(a.Alg.CryptoFunctions) == 0 {
		t.Errorf("ML-KEM-768 = %+v, %+v", a, a.Alg)
	}
	// A caller must not be able to change the catalogue.
	*a.Alg.NISTQuantumLevel = 1
	Parts("X25519MLKEM768")[0] = "changed"
	if got := *Component("ML-KEM-768").Alg.NISTQuantumLevel; got != 3 {
		t.Errorf("a component shares its NIST category with the catalogue: %d", got)
	}
	if got := Parts("X25519MLKEM768")[0]; got != "ML-KEM-768" {
		t.Errorf("Parts shares its list with the catalogue: %s", got)
	}
	for _, a := range []*model.Asset{Component("no-such-name"), Unrecognised("ML-KEM-768")} {
		if a.Alg.Primitive != "unknown" || a.Alg.NISTQuantumLevel != nil {
			t.Errorf("%s = %+v, want an algorithm of unknown kind", a.Name, a.Alg)
		}
	}
	if Known("no-such-name") || !Known("AES-256-GCM") {
		t.Error("Known is wrong")
	}
}
