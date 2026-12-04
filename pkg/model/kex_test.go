// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package model

import "testing"

func TestKexList(t *testing.T) {
	var l KexList
	for _, n := range []string{"ECP-384", KexNone, "ECP-384", "ML-KEM-768", KexNone} {
		l.Add(n)
	}
	if got, want := l.String(), "ECP-384 none ML-KEM-768"; got != want {
		t.Errorf("String() = %q, want %q (in order, without duplicates)", got, want)
	}
	if got := (KexList{}).String(); got != "" {
		t.Errorf("empty list = %q", got)
	}
	if got, want := PropKexAdditional(3), "cbom-netscan:kex:additional-3"; got != want {
		t.Errorf("PropKexAdditional(3) = %q, want %q", got, want)
	}
}
