// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// BOMRef returns a deterministic bom-ref for an asset.
//
// Format:
//
//	"crypto/" + first 16 hex characters of SHA-256(type NUL name)
//
// Using NUL (0x00) as field separator because it cannot appear in the
// field values, so there are no collisions between adjacent fields.
//
// Using only 16 hex chars (8 bytes, 64 bits) keeps bom-refs short while
// keeping the collision probability negligible for any realistic CBOM
// (< 1-in-a-trillion for up to ~10,000 assets).
//
// The input's file name is deliberately not part of it: the same component
// gets the same bom-ref in every backup of a device, so CBOMs of nightly
// backups (fw-2026-12-01.conf, fw-2026-12-02.conf) can be compared ref by
// ref. Names already carry what tells components apart within one CBOM,
// such as the VDOM; the evidence occurrences still record the file name.
func BOMRef(t AssetType, name string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s", t, name)
	return "crypto/" + hex.EncodeToString(h.Sum(nil))[:16]
}
