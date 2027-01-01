// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// NewInventory creates an empty Inventory with the dedupe map initialised.
// Always use this constructor; the zero value of Inventory has a nil map
// and will panic on Add().
func NewInventory() *Inventory {
	return &Inventory{
		byKey:  make(map[string]*Asset),
		byID:   make(map[string]*Asset),
		seen:   make(map[*Asset]*evidenceSet),
		Limits: Limits{Components: NoLimit, Evidence: NoLimit},
	}
}

// Add inserts an asset into the inventory and returns the asset that is
// stored: a itself, or the existing asset it was merged into.
//
// Deduplication key: (Type, Name, OID).  If an asset with the same key
// already exists, the new asset's evidence is merged into the existing
// one instead of creating a duplicate component.  This is the expected
// behaviour when the same algorithm appears in multiple config blocks or
// in both a config file and a live TLS scan.  Callers that reference the
// asset from elsewhere must use the returned asset's ID, since the existing
// asset keeps its own ID.
//
// A new asset with an empty ID gets one from BOMRef() (its type and name),
// so callers do not have to compute bom-refs. A duplicate
// is not given an ID: use the returned asset's. A new asset whose ID is
// already taken by another stored asset (same type and name, different OID)
// gets a different one; see uniqueID.
//
// Add is O(1) per call, also for an asset that is a duplicate of one already
// stored many times (see merge).
func (inv *Inventory) Add(a *Asset) *Asset {
	key := string(a.Type) + "\x00" + a.Name + "\x00" + a.OID
	existing, dup := inv.byKey[key]
	if inv.exceeded != "" {
		// Past a limit nothing more is stored, so memory stops growing;
		// the caller checks Exceeded and does not emit a CBOM.
		if dup {
			return existing
		}
		inv.setID(a)
		return a
	}
	if dup {
		if splitDuplicate(existing, a) {
			a.Name = disambiguate(a)
			a.ID = ""
			return inv.Add(a)
		}
		before := len(existing.Evidence)
		inv.merge(existing, a)
		inv.countEvidence(len(existing.Evidence) - before)
		return existing
	}

	if len(inv.Assets) >= inv.Limits.Components {
		inv.exceeded = "components"
		inv.setID(a)
		return a
	}
	inv.setID(a)
	inv.uniqueID(a)
	inv.byKey[key] = a
	inv.byID[a.ID] = a
	inv.Assets = append(inv.Assets, a)
	inv.countEvidence(len(a.Evidence))
	return a
}

// uniqueID keeps bom-refs unique, as CycloneDX requires. BOMRef hashes the
// type, name, and location but not the OID, while the merge key includes the
// OID, so two algorithms with one name and different OIDs are two components
// that would share a bom-ref. The first keeps its ref, so refs other
// extractors computed with BOMRef still point at it; a later one gets a ref
// that also covers its OID (and a counter, should even that be taken). The
// result depends only on the order of Add calls, which is fixed.
func (inv *Inventory) uniqueID(a *Asset) {
	if _, taken := inv.byID[a.ID]; !taken {
		return
	}
	base := a.ID
	id := BOMRef(a.Type, base+"\x00"+a.Name+"\x00oid:"+a.OID)
	for n := 2; ; n++ {
		if _, taken := inv.byID[id]; !taken {
			break
		}
		id = BOMRef(a.Type, base+"\x00"+a.Name+"\x00oid:"+a.OID+"\x00"+strconv.Itoa(n))
	}
	a.ID = id
}

// setID gives a new asset its bom-ref if it has none; a duplicate keeps the
// stored asset's.
func (inv *Inventory) setID(a *Asset) {
	if a.ID == "" {
		a.ID = BOMRef(a.Type, a.Name)
	}
}

// CountExternalWarnings counts n warnings that are kept outside the
// inventory, such as the parser's, toward Limits.Evidence. The limit itself
// stays the configured value, so a LimitError reports that value.
func (inv *Inventory) CountExternalWarnings(n int) {
	inv.countEvidence(n)
}

// CountEvidence counts n places toward Limits.Evidence that are not stored,
// because they are the same as one that is, such as several values on one
// line. Each can still make a component larger.
func (inv *Inventory) CountEvidence(n int) {
	inv.countEvidence(n)
}

// countEvidence adds n stored evidence occurrences or warnings and notes when
// Limits.Evidence is passed.
func (inv *Inventory) countEvidence(n int) {
	inv.evidence += n
	if inv.evidence > inv.Limits.Evidence && inv.exceeded == "" {
		inv.exceeded = "evidence"
	}
}

// Exceeded reports whether a limit in inv.Limits was reached, as a
// *LimitError. Once one is, later additions are not stored, so the inventory
// is incomplete and must not be emitted.
func (inv *Inventory) Exceeded() error {
	switch inv.exceeded {
	case "components":
		return &LimitError{Kind: "components", Limit: inv.Limits.Components}
	case "evidence":
		return &LimitError{Kind: "evidence", Limit: inv.Limits.Evidence}
	}
	return nil
}

// LimitError says which inventory limit was reached.
type LimitError struct {
	Kind  string // "components" or "evidence"
	Limit int
	// AtLeast is set when the count already equals the limit, not above it,
	// and the caller refuses that too (as the fortios command does for
	// parser warnings alone); the message then says "N or more".
	AtLeast bool
}

func (e *LimitError) Error() string {
	what := "evidence occurrences and warnings"
	if e.Kind == "components" {
		what = "CBOM components"
	}
	if e.AtLeast {
		return fmt.Sprintf("%d or more %s", e.Limit, what)
	}
	return fmt.Sprintf("more than %d %s", e.Limit, what)
}

// merge folds a duplicate into the stored asset so that the result does not
// depend on which extractor added the asset first:
//   - evidence occurrences are added unless an identical one is already there
//     (the same proposal line naming one algorithm twice gives one occurrence);
//   - properties are combined. If both set a key to different values, the
//     smaller value is kept, so the outcome is the same in either order, and
//     a merge-conflict warning names both values, because a real conflict
//     means two extractors disagree about the same component.
//
// DependsOn is the union of both copies, first-seen order, so a hybrid
// algorithm (or a protocol) that two extractors attach different children
// to keeps every child whichever ran first.
//
// The algorithm, protocol, certificate, or material details of the stored
// asset are kept; if the duplicate's details differ, that is also reported
// as a merge-conflict. Protocols and certificates with different details
// are not merged: Add keeps both, renaming the second (see splitDuplicate).
// extract/shared_test.go checks that the extractors define shared
// components identically.
func (inv *Inventory) merge(existing, a *Asset) {
	es := inv.seen[existing]
	if es == nil || es.n > len(existing.Evidence) {
		es = &evidenceSet{set: make(map[Evidence]struct{}, len(existing.Evidence)+len(a.Evidence))}
		inv.seen[existing] = es
	}
	for _, ev := range existing.Evidence[es.n:] {
		es.set[ev] = struct{}{}
	}
	for _, ev := range a.Evidence {
		if _, dup := es.set[ev]; !dup {
			es.set[ev] = struct{}{}
			existing.Evidence = append(existing.Evidence, ev)
		}
	}
	es.n = len(existing.Evidence)
	if len(a.Properties) > 0 && existing.Properties == nil {
		existing.Properties = map[string]string{}
	}
	keys := make([]string, 0, len(a.Properties))
	for k := range a.Properties {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		v := a.Properties[k]
		old, ok := existing.Properties[k]
		switch {
		case !ok:
			existing.Properties[k] = v
		case v != old:
			lo, hi := min(v, old), max(v, old)
			existing.Properties[k] = lo
			inv.conflict(existing, a, fmt.Sprintf("property %s was set to %q and to %q; kept %q", k, lo, hi, lo))
		}
	}
	existing.DependsOn = Unique(slices.Concat(existing.DependsOn, a.DependsOn))
	if !reflect.DeepEqual(existing.Alg, a.Alg) || !reflect.DeepEqual(existing.Proto, a.Proto) ||
		!reflect.DeepEqual(existing.Cert, a.Cert) || !reflect.DeepEqual(existing.Mat, a.Mat) {
		inv.conflict(existing, a, "two copies have different algorithm, protocol, certificate, or material details; kept the first")
	}
}

// splitDuplicate is true when two assets share a merge key but are not the
// same object: two IPsec tunnels named "vpn" with different proposals, or
// two certificates with the same CN. Algorithms with the same name are one
// algorithm; a detail mismatch there is a merge-conflict, not a new row.
func splitDuplicate(existing, a *Asset) bool {
	switch a.Type {
	case AssetTypeProtocol, AssetTypeCertificate:
		return !reflect.DeepEqual(existing.Alg, a.Alg) || !reflect.DeepEqual(existing.Proto, a.Proto) ||
			!reflect.DeepEqual(existing.Cert, a.Cert) || !reflect.DeepEqual(existing.Mat, a.Mat)
	case AssetTypeRelatedMaterial:
		// Material read from one config entry (Line set), such as a
		// certificate's keys: a second edit with the same name and other key
		// details is a separate component, like its certificate.
		return a.Line > 0 && !reflect.DeepEqual(existing.Mat, a.Mat)
	}
	return false
}

// disambiguate names a split duplicate after the line of the entry that
// defines it (Asset.Line), or else its first evidence occurrence. Without a
// line, or with a name that has one already, as for a third copy on one line,
// it is named after its details: a counter would have to pass every earlier
// copy, and a crafted backup can have thousands.
func disambiguate(a *Asset) string {
	line := a.Line
	if line == 0 {
		line = firstEvidence(a).Line
	}
	if line > 0 && !strings.Contains(a.Name, " (line ") {
		return a.Name + " (line " + strconv.Itoa(line) + ")"
	}
	details, _ := json.Marshal([]any{a.Alg, a.Proto, a.Cert, a.Mat}) // plain values, which always encode
	sum := sha256.Sum256(details)
	return a.Name + " (duplicate " + hex.EncodeToString(sum[:8]) + ")"
}

func firstEvidence(a *Asset) Evidence {
	if a == nil || len(a.Evidence) == 0 {
		return Evidence{}
	}
	return a.Evidence[0]
}

// Unique returns refs in order, each once and without empty ones.
func Unique(refs []string) []string {
	seen := make(map[string]bool, len(refs))
	var out []string
	for _, ref := range refs {
		if ref != "" && !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	return out
}

func (inv *Inventory) conflict(stored, incoming *Asset, detail string) {
	ev := Evidence{Symbol: stored.Name}
	if got := firstEvidence(incoming); got.Location != "" || got.Line > 0 {
		ev = got
		if ev.Symbol == "" {
			ev.Symbol = stored.Name
		}
	} else if got := firstEvidence(stored); got.Location != "" || got.Line > 0 {
		ev = got
		if ev.Symbol == "" {
			ev.Symbol = stored.Name
		}
	}
	inv.AddWarning(Warning{
		Code:    "merge-conflict",
		Message: fmt.Sprintf("component %q: %s", stored.Name, detail),
		Ev:      ev,
	})
}

// AddWarning appends a warning to the inventory.
func (inv *Inventory) AddWarning(w Warning) {
	if inv.exceeded != "" {
		return
	}
	inv.Warnings = append(inv.Warnings, w)
	inv.countEvidence(1)
}

// AddSource records a source artefact.  The Reader is not consumed here.
func (inv *Inventory) AddSource(s Source) {
	inv.Sources = append(inv.Sources, s)
}
