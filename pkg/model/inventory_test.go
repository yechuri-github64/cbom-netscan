// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package model_test

import (
	"fmt"
	"slices"
	"strconv"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

func asset(props map[string]string, ev ...model.Evidence) *model.Asset {
	return &model.Asset{
		Type: model.AssetTypeAlgorithm, Name: "AES-256-GCM",
		Alg: &model.Algorithm{Primitive: "ae"}, Properties: props, Evidence: ev,
	}
}

var (
	evA = model.Evidence{Location: "fw.conf", Line: 5, Symbol: "vpn ipsec phase1-interface/t/proposal"}
	evB = model.Evidence{Location: "fw.conf", Line: 9, Symbol: "system ssh-config/ssh-enc-algo"}
)

func TestAdd_ReturnsStoredAsset(t *testing.T) {
	inv := model.NewInventory()
	first := inv.Add(asset(nil, evA))
	second := inv.Add(asset(nil, evB))
	if second != first || len(inv.Assets) != 1 {
		t.Fatalf("duplicate not merged: %d assets, same pointer %v", len(inv.Assets), second == first)
	}
	if first.ID == "" {
		t.Errorf("ID not set")
	}
}

// TestAdd_BOMRefsStayUnique checks that two algorithms with one name and
// different OIDs, which the merge key keeps apart, do not share a bom-ref,
// with explicit refs (as the extractors compute them) and with derived ones.
// The first keeps the plain ref; the same name and OID still merges.
func TestAdd_BOMRefsStayUnique(t *testing.T) {
	for _, explicit := range []bool{true, false} {
		inv := model.NewInventory()
		alg := func(oid string, ev model.Evidence) *model.Asset {
			a := asset(nil, ev)
			a.Name, a.OID = "ECDSA-P256", oid
			if explicit {
				a.ID = model.BOMRef(model.AssetTypeAlgorithm, a.Name)
			}
			return a
		}
		first := inv.Add(alg("1.2.840.10045.2.1", evA))
		second := inv.Add(alg("1.2.840.10045.3.1.7", evB))
		third := inv.Add(alg("1.3.132.0.10", evB))
		again := inv.Add(alg("1.2.840.10045.3.1.7", evA))

		if want := model.BOMRef(model.AssetTypeAlgorithm, "ECDSA-P256"); first.ID != want {
			t.Errorf("explicit=%v: first ID = %s, want the plain BOMRef %s", explicit, first.ID, want)
		}
		ids := map[string]bool{}
		for _, a := range inv.Assets {
			if ids[a.ID] {
				t.Errorf("explicit=%v: bom-ref %s used twice", explicit, a.ID)
			}
			ids[a.ID] = true
		}
		if len(inv.Assets) != 3 || second == first || third == second {
			t.Errorf("explicit=%v: %d assets, want 3 (one per OID)", explicit, len(inv.Assets))
		}
		if again != second {
			t.Errorf("explicit=%v: same name and OID did not merge into the stored asset", explicit)
		}
	}
}

func TestAdd_DedupesEvidence(t *testing.T) {
	inv := model.NewInventory()
	inv.Add(asset(nil, evA))
	inv.Add(asset(nil, evA)) // same proposal line naming the algorithm twice
	inv.Add(asset(nil, evB, evA))
	got := inv.Assets[0].Evidence
	if len(got) != 2 || got[0] != evA || got[1] != evB {
		t.Errorf("evidence = %+v, want [evA evB] with no duplicates", got)
	}
}

// TestAdd_MergeIsOrderIndependent adds the same two assets in both orders and
// expects the same properties: combined, and the smaller value on a conflict.
func TestAdd_MergeIsOrderIndependent(t *testing.T) {
	x := map[string]string{"cbom-netscan:a": "1", "cbom-netscan:conflict": "zeta"}
	y := map[string]string{"cbom-netscan:b": "2", "cbom-netscan:conflict": "alpha"}
	result := func(first, second map[string]string) (string, []model.Warning) {
		inv := model.NewInventory()
		inv.Add(asset(clone(first)))
		inv.Add(asset(clone(second)))
		return fmt.Sprint(inv.Assets[0].Properties), inv.Warnings
	}
	xy, wxy := result(x, y)
	yx, wyx := result(y, x)
	want := fmt.Sprint(map[string]string{"cbom-netscan:a": "1", "cbom-netscan:b": "2", "cbom-netscan:conflict": "alpha"})
	if xy != want || yx != want {
		t.Errorf("x then y = %s, y then x = %s, want %s for both", xy, yx, want)
	}
	// The conflict is reported, with the same text in either order.
	wantMsg := `component "AES-256-GCM": property cbom-netscan:conflict was set to "alpha" and to "zeta"; kept "alpha"`
	for _, ws := range [][]model.Warning{wxy, wyx} {
		if len(ws) != 1 || ws[0].Code != "merge-conflict" || ws[0].Message != wantMsg {
			t.Errorf("warnings = %+v, want one merge-conflict: %s", ws, wantMsg)
		}
	}
	// Equal values are not a conflict.
	if _, ws := result(map[string]string{"k": "v"}, map[string]string{"k": "v"}); len(ws) != 0 {
		t.Errorf("equal values produced warnings %+v", ws)
	}

	inv := model.NewInventory()
	inv.Add(asset(nil))
	inv.Add(asset(map[string]string{"cbom-netscan:a": "1"}))
	if inv.Assets[0].Properties["cbom-netscan:a"] != "1" {
		t.Errorf("properties from a later duplicate were dropped when the first had none")
	}
}

func clone(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// TestAdd_DetailConflictWarns: duplicates with different algorithm details
// keep the first and report a merge-conflict.
func TestAdd_DetailConflictWarns(t *testing.T) {
	inv := model.NewInventory()
	inv.Add(asset(nil))
	other := asset(nil)
	other.Alg = &model.Algorithm{Primitive: "block-cipher"}
	inv.Add(other)
	if got := inv.Assets[0].Alg.Primitive; got != "ae" {
		t.Errorf("primitive = %s, want the first copy's ae", got)
	}
	if len(inv.Warnings) != 1 || inv.Warnings[0].Code != "merge-conflict" {
		t.Errorf("warnings = %+v, want one merge-conflict", inv.Warnings)
	}
}

func TestAdd_DetailConflictIncludesLine(t *testing.T) {
	inv := model.NewInventory()
	inv.Add(asset(nil, evA))
	other := asset(nil, evB)
	other.Alg = &model.Algorithm{Primitive: "block-cipher"}
	inv.Add(other)
	w := inv.Warnings[0]
	if w.Ev.Line != evB.Line || w.Ev.Location != evB.Location {
		t.Errorf("merge-conflict evidence = %+v, want line %d of %s", w.Ev, evB.Line, evB.Location)
	}
}

func TestAdd_SplitsConflictingProtocols(t *testing.T) {
	inv := model.NewInventory()
	first := inv.Add(&model.Asset{
		Type: model.AssetTypeProtocol, Name: "FortiOS IPsec phase1-interface vpn",
		Proto:    &model.Protocol{Type: "ike", Version: "2"},
		Evidence: []model.Evidence{{Location: "fw.conf", Line: 3, Symbol: "vpn ipsec phase1-interface/vpn/ike-version"}},
	})
	second := inv.Add(&model.Asset{
		Type: model.AssetTypeProtocol, Name: "FortiOS IPsec phase1-interface vpn",
		Proto:    &model.Protocol{Type: "ike", Version: "1"},
		Evidence: []model.Evidence{{Location: "fw.conf", Line: 8, Symbol: "vpn ipsec phase1-interface/vpn/ike-version"}},
	})
	if first == second || len(inv.Assets) != 2 {
		t.Fatalf("conflicting protocols merged: %d assets, same pointer %v", len(inv.Assets), first == second)
	}
	if second.Name != "FortiOS IPsec phase1-interface vpn (line 8)" {
		t.Errorf("second name = %q, want a line suffix", second.Name)
	}
	if len(inv.Warnings) != 0 {
		t.Errorf("warnings = %+v, want none (split, not merge-conflict)", inv.Warnings)
	}
}

// TestAdd_SplitDuplicateNamedByEntryLine checks that a split duplicate is
// named after the line of the entry that defines it (Asset.Line, the edit
// line), not after its first evidence occurrence (a set line inside it).
func TestAdd_SplitDuplicateNamedByEntryLine(t *testing.T) {
	inv := model.NewInventory()
	inv.Add(&model.Asset{
		Type: model.AssetTypeProtocol, Name: "FortiOS IPsec phase1-interface vpn", Line: 2,
		Proto:    &model.Protocol{Type: "ike", Version: "2"},
		Evidence: []model.Evidence{{Location: "fw.conf", Line: 3, Symbol: "vpn ipsec phase1-interface/vpn/ike-version"}},
	})
	second := inv.Add(&model.Asset{
		Type: model.AssetTypeProtocol, Name: "FortiOS IPsec phase1-interface vpn", Line: 7,
		Proto:    &model.Protocol{Type: "ike", Version: "1"},
		Evidence: []model.Evidence{{Location: "fw.conf", Line: 9, Symbol: "vpn ipsec phase1-interface/vpn/ike-version"}},
	})
	if second.Name != "FortiOS IPsec phase1-interface vpn (line 7)" {
		t.Errorf("second name = %q, want the edit line 7", second.Name)
	}
}

// TestAdd_CopiesOnOneLine: copies of one entry that are on one line, with
// different details, are named after the details. Each has a short name of its
// own however many there are, an equal copy is not a new component, and a name
// that is taken does not hide a copy.
func TestAdd_CopiesOnOneLine(t *testing.T) {
	const gateway = "PAN-OS IKE gateway gw"
	add := func(inv *model.Inventory, name, version string) *model.Asset {
		return inv.Add(&model.Asset{Type: model.AssetTypeProtocol, Name: name, Line: 1, Proto: &model.Protocol{Type: "ike", Version: version}})
	}
	inv, stored := model.NewInventory(), map[string]*model.Asset{}
	for i := range 1000 {
		a := add(inv, gateway, strconv.Itoa(i))
		if stored[a.Name] != nil || len(a.Name) > len(gateway+" (line 1) (duplicate 0123456789abcdef)") {
			t.Fatalf("copy %d is named %q", i, a.Name)
		}
		stored[a.Name] = a
	}
	for i := range 1000 {
		if a := add(inv, gateway, strconv.Itoa(i)); stored[a.Name] != a || a.Proto.Version != strconv.Itoa(i) {
			t.Fatalf("copy %d again is %q with version %s", i, a.Name, a.Proto.Version)
		}
	}
	if len(inv.Assets) != 1000 {
		t.Errorf("%d components, want 1000", len(inv.Assets))
	}

	// The name does not depend on the copies before it, only on the details.
	inv = model.NewInventory()
	add(inv, gateway, "0")
	add(inv, gateway, "1")
	last := add(inv, gateway, "999")
	if stored[last.Name] == nil || stored[last.Name].Proto.Version != "999" {
		t.Errorf("without the copies before it, the last one is named %q", last.Name)
	}
	// Another entry has the name that the last copy would get.
	inv = model.NewInventory()
	other := add(inv, last.Name, "other")
	add(inv, gateway, "0")
	add(inv, gateway, "1")
	if a := add(inv, gateway, "999"); a == other || a.Proto.Version != "999" || other.Proto.Version != "other" || add(inv, gateway, "999") != a || len(inv.Assets) != 4 {
		t.Errorf("a taken name: the copy is %q with version %s, and there are %d components", a.Name, a.Proto.Version, len(inv.Assets))
	}
}

func TestUnique(t *testing.T) {
	if got := model.Unique([]string{"b", "", "a", "b", "", "c", "a"}); !slices.Equal(got, []string{"b", "a", "c"}) {
		t.Errorf("Unique = %q, want b, a and c", got)
	}
}

func TestAdd_UnionsDependsOn(t *testing.T) {
	inv := model.NewInventory()
	a := inv.Add(&model.Asset{
		Type: model.AssetTypeAlgorithm, Name: "X25519MLKEM768",
		Alg: &model.Algorithm{Primitive: "combiner"}, DependsOn: []string{"ref-a", "ref-b"},
	})
	inv.Add(&model.Asset{
		Type: model.AssetTypeAlgorithm, Name: "X25519MLKEM768",
		Alg: &model.Algorithm{Primitive: "combiner"}, DependsOn: []string{"ref-b", "ref-c"},
	})
	if got, want := fmt.Sprint(a.DependsOn), "[ref-a ref-b ref-c]"; got != want {
		t.Errorf("DependsOn = %s, want %s", got, want)
	}
	invYX := model.NewInventory()
	b := invYX.Add(&model.Asset{
		Type: model.AssetTypeAlgorithm, Name: "X25519MLKEM768",
		Alg: &model.Algorithm{Primitive: "combiner"}, DependsOn: []string{"ref-b", "ref-c"},
	})
	invYX.Add(&model.Asset{
		Type: model.AssetTypeAlgorithm, Name: "X25519MLKEM768",
		Alg: &model.Algorithm{Primitive: "combiner"}, DependsOn: []string{"ref-a", "ref-b"},
	})
	if got, want := fmt.Sprint(b.DependsOn), "[ref-b ref-c ref-a]"; got != want {
		t.Errorf("reverse order DependsOn = %s, want %s", got, want)
	}
}
