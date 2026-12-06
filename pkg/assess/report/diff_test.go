// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// diffPair is a FortiOS golden CBOM and a later version of it: the SSL VPN
// keeps only its hybrid groups, the partner-sig tunnel is gone, and an
// algorithm is new.
func diffPair(t *testing.T) (*assess.CBOM, *assess.CBOM) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", "fortios-certs-sslvpn-7.6.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	oldC, err := assess.Read(data)
	if err != nil {
		t.Fatal(err)
	}
	var bom map[string]any
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	var kept []any
	for _, c := range bom["components"].([]any) {
		m := c.(map[string]any)
		switch m["name"] {
		case "FortiOS IPsec phase1-interface partner-sig":
			continue
		case "FortiOS SSL VPN TLS 1.3":
			for _, p := range m["properties"].([]any) {
				if pm := p.(map[string]any); pm["name"] == "cbom-netscan:kex:options" {
					pm["value"] = "X25519MLKEM768 SecP384r1MLKEM1024"
				}
			}
		}
		kept = append(kept, m)
	}
	bom["components"] = append(kept, map[string]any{"bom-ref": "crypto/new-alg", "type": "cryptographic-asset", "name": "ML-KEM-1024-extra",
		"cryptoProperties": map[string]any{"assetType": "algorithm", "algorithmProperties": map[string]any{"primitive": "kem"}}})
	out, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	newC, err := assess.Read(out)
	if err != nil {
		t.Fatal(err)
	}
	return oldC, newC
}

func TestDiffGolden(t *testing.T) {
	rs, err := rules.Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	oldC, newC := diffPair(t)
	d := assess.Compare(oldC, newC, rs, assess.Meta{File: "fw01-2026q4.cdx.json", ToolVersion: "test"}, assess.Meta{File: "fw01-2027q1.cdx.json", ToolVersion: "test"})
	compare(t, filepath.Join("..", "testdata", "golden", "diff.md"), DiffMarkdown(d))
	js, err := DiffJSON(d)
	if err != nil {
		t.Fatal(err)
	}
	compare(t, filepath.Join("..", "testdata", "golden", "diff.json"), js)
}

// Names from the CBOMs cannot add markup to the comparison.
func TestDiffMarkdownEscapes(t *testing.T) {
	d := &assess.Diff{
		Old:     assess.Side{CBOM: assess.CBOMInfo{File: "a|b<i>"}},
		New:     assess.Side{CBOM: assess.CBOMInfo{File: "[x](http://example.invalid)"}},
		Added:   []assess.DiffComponent{{Name: "`code`", AssetType: "algorithm"}},
		Changed: []assess.DiffChange{{DiffComponent: assess.DiffComponent{Name: "n"}, Fields: []assess.FieldChange{{Field: "property p", Old: "*bold*", New: "x|y"}}}},
	}
	out := DiffMarkdown(d)
	for _, bad := range []string{"a|b", "<i>", "[x](", "`code`", "*bold*", "x|y"} {
		if bytes.Contains(out, []byte(bad)) {
			t.Errorf("comparison contains %q unescaped", bad)
		}
	}
}
