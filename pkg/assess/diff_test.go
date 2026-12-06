// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

const diffBase = "../testdata/golden/fortios-certs-sslvpn-7.6.cdx.json"

// editedCBOM reads a CBOM file, lets edit change its JSON, and reads the
// result back.
func editedCBOM(t *testing.T, path string, edit func(bom map[string]any)) *CBOM {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var bom map[string]any
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	edit(bom)
	out, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Read(out)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// component returns the component named name in a decoded CBOM.
func component(t *testing.T, bom map[string]any, name string) map[string]any {
	t.Helper()
	for _, c := range bom["components"].([]any) {
		if m := c.(map[string]any); m["name"] == name {
			return m
		}
	}
	t.Fatalf("no component %q", name)
	return nil
}

func setProperty(c map[string]any, name, value string) {
	props, _ := c["properties"].([]any)
	for _, p := range props {
		if m := p.(map[string]any); m["name"] == name {
			m["value"] = value
			return
		}
	}
	c["properties"] = append(props, map[string]any{"name": name, "value": value})
}

func pqcSet(t *testing.T) *rules.RuleSet {
	t.Helper()
	rs, err := rules.Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// A CBOM compared with itself has no change.
func TestCompareSame(t *testing.T) {
	c := readFile(t, diffBase)
	d := Compare(c, c, pqcSet(t), Meta{File: "a"}, Meta{File: "b"})
	if len(d.Added)+len(d.Removed)+len(d.Changed)+len(d.Verdicts)+len(d.Warnings) != 0 || d.Common == 0 {
		t.Errorf("diff of a CBOM with itself = %+v", d)
	}
}

// The SSL VPN drops its classical groups, a tunnel goes, an algorithm is
// added, and a line number moves: the verdict changes, the removal and the
// addition are reported, and the line number is not.
func TestCompareChanges(t *testing.T) {
	oldC := readFile(t, diffBase)
	var lineProp string
	newC := editedCBOM(t, diffBase, func(bom map[string]any) {
		tls := component(t, bom, "FortiOS SSL VPN TLS 1.3")
		setProperty(tls, "cbom-netscan:kex:options", "X25519MLKEM768 SecP384r1MLKEM1024")
		dc := component(t, bom, "FortiOS IPsec phase1-interface dc-sig")
		for _, p := range dc["properties"].([]any) {
			if m := p.(map[string]any); strings.HasSuffix(m["name"].(string), ":line") {
				lineProp = m["name"].(string)
				m["value"] = "999"
				break
			}
		}
		var kept []any
		for _, c := range bom["components"].([]any) {
			if c.(map[string]any)["name"] != "FortiOS IPsec phase1-interface partner-sig" {
				kept = append(kept, c)
			}
		}
		kept = append(kept, map[string]any{"bom-ref": "crypto/new-alg", "type": "cryptographic-asset", "name": "ML-KEM-1024-extra",
			"cryptoProperties": map[string]any{"assetType": "algorithm", "algorithmProperties": map[string]any{"primitive": "kem"}}})
		bom["components"] = kept
	})
	if lineProp == "" {
		t.Fatal("dc-sig has no :line property to move")
	}
	d := Compare(oldC, newC, pqcSet(t), Meta{File: "old"}, Meta{File: "new"})

	if len(d.Removed) != 1 || d.Removed[0].Name != "FortiOS IPsec phase1-interface partner-sig" {
		t.Errorf("removed = %+v, want partner-sig", d.Removed)
	}
	if len(d.Added) != 1 || d.Added[0].Name != "ML-KEM-1024-extra" {
		t.Errorf("added = %+v, want the new algorithm", d.Added)
	}
	if len(d.Changed) != 1 || d.Changed[0].Name != "FortiOS SSL VPN TLS 1.3" || len(d.Changed[0].Fields) != 1 || d.Changed[0].Fields[0].Field != "property cbom-netscan:kex:options" {
		t.Errorf("changed = %+v, want only the SSL VPN's kex:options (not %s)", d.Changed, lineProp)
	}
	got := map[string]string{}
	for _, v := range d.Verdicts {
		var o, n string
		if v.Old != nil {
			o = v.Old.KeyExchange
		}
		if v.New != nil {
			n = v.New.KeyExchange
		}
		got[v.Name] = o + " -> " + n
	}
	want := map[string]string{
		"FortiOS SSL VPN TLS 1.3":                    "pq-optional -> hybrid",
		"FortiOS IPsec phase1-interface partner-sig": "classical -> ",
	}
	if len(got) != len(want) {
		t.Errorf("verdict changes = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q, want %q", k, got[k], v)
		}
	}
}

// A change of PPK and notes alone, with the same verdict, is a result
// change; a renewed certificate is a component change; a new CBOM older
// than the old one, and CBOMs from different tool versions, are warned about.
func TestCompareDetailsAndWarnings(t *testing.T) {
	oldC := readFile(t, diffBase)
	var certName string
	newC := editedCBOM(t, diffBase, func(bom map[string]any) {
		setProperty(component(t, bom, "FortiOS IPsec phase1-interface dc-sig"), "cbom-netscan:kex:ppk", "optional")
		for _, c := range bom["components"].([]any) {
			m := c.(map[string]any)
			cp, _ := m["cryptoProperties"].(map[string]any)
			if cert, ok := cp["certificateProperties"].(map[string]any); ok && certName == "" {
				cert["notValidAfter"] = "2031-01-01T00:00:00Z"
				certName = m["name"].(string)
			}
		}
		meta := bom["metadata"].(map[string]any)
		meta["timestamp"] = "2020-01-01T00:00:00Z"
		meta["tools"] = map[string]any{"components": []any{map[string]any{"type": "application", "name": "cbom-netscan", "version": "9.9.9"}}}
	})
	if certName == "" {
		t.Fatal("no certificate in the CBOM")
	}
	d := Compare(oldC, newC, pqcSet(t), Meta{}, Meta{})
	var ppk *VerdictChange
	for i, v := range d.Verdicts {
		if v.Name == "FortiOS IPsec phase1-interface dc-sig" {
			ppk = &d.Verdicts[i]
		}
	}
	if ppk == nil || ppk.Old.KeyExchange != ppk.New.KeyExchange || ppk.New.PPK != "optional" || !slices.Contains(ppk.New.Notes, "ppk") {
		t.Errorf("dc-sig with an optional PPK added: %+v, want a result change with the same verdict, PPK optional and the ppk note", ppk)
	}
	var renewed bool
	for _, c := range d.Changed {
		for _, f := range c.Fields {
			renewed = renewed || (c.Name == certName && f.Field == "not valid after" && f.New == "2031-01-01T00:00:00Z")
		}
	}
	if !renewed {
		t.Errorf("changed = %+v, want %s's not valid after", d.Changed, certName)
	}
	var codes []string
	for _, w := range d.Warnings {
		codes = append(codes, w.Code)
	}
	for _, want := range []string{"different-generator", "new-is-older"} {
		if !slices.Contains(codes, want) {
			t.Errorf("warnings = %v, want %s", codes, want)
		}
	}
}

// CBOMs with nothing in common, or not made by cbom-netscan, are warned
// about.
func TestCompareWarnings(t *testing.T) {
	a := readFile(t, diffBase)
	b := editedCBOM(t, diffBase, func(bom map[string]any) {
		bom["metadata"] = map[string]any{"tools": map[string]any{"components": []any{map[string]any{"type": "application", "name": "other-tool"}}}}
		for _, c := range bom["components"].([]any) {
			m := c.(map[string]any)
			m["bom-ref"] = "x-" + m["bom-ref"].(string)
			delete(m, "properties")
		}
		delete(bom, "dependencies")
	})
	d := Compare(a, b, pqcSet(t), Meta{}, Meta{})
	var codes []string
	for _, w := range d.Warnings {
		codes = append(codes, w.Code)
	}
	if !slices.Contains(codes, "no-common-component") || !slices.Contains(codes, "foreign-cbom") {
		t.Errorf("warnings = %v, want no-common-component and foreign-cbom", codes)
	}
}
