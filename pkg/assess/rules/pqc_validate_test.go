// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"strings"
	"testing"
)

type object = map[string]any

// pqcDoc decodes the built-in pqc rule set into plain maps and slices, so a
// test can break one field and encode it again.
func pqcDoc(t *testing.T) object {
	t.Helper()
	data, err := files.ReadFile("pqc.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc object
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func parseDoc(t *testing.T, doc object) error {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Parse(data)
	return err
}

func pqcPart(doc object) object { return doc["pqc"].(object) }

func pqcList(doc object, key string) []any { return pqcPart(doc)[key].([]any) }

func pqcItem(doc object, key string, i int) object { return pqcList(doc, key)[i].(object) }

func firstSource(o object) object { return o["sources"].([]any)[0].(object) }

// TestPQCValidateRefuses breaks the built-in pqc rule set in one way per case
// and checks that Parse refuses it, for the reason the case names.
func TestPQCValidateRefuses(t *testing.T) {
	if err := parseDoc(t, pqcDoc(t)); err != nil {
		t.Fatalf("pqc rule set refused after a JSON round trip: %v", err)
	}
	classical := func(doc object) object { return pqcPart(doc)["classicalPublicKey"].(object) }
	cases := []struct {
		name string
		edit func(doc object)
		want string
	}{
		{"no KEMs", func(d object) { pqcPart(d)["kems"] = []any{} }, "pqc.kems is empty"},
		{"no signatures", func(d object) { pqcPart(d)["signatures"] = []any{} }, "pqc.signatures is empty"},
		{"KEM without a name", func(d object) { pqcItem(d, "kems", 0)["name"] = "" },
			`pqc.kems: missing or repeated name ""`},
		{"signature name used twice", func(d object) { pqcItem(d, "signatures", 1)["name"] = pqcItem(d, "signatures", 0)["name"] },
			`pqc.signatures: missing or repeated name "ML-DSA-44"`},
		{"KEM OID not dotted", func(d object) { pqcItem(d, "kems", 0)["oid"] = "2.16.840.x" },
			`pqc.kems ML-KEM-512: "2.16.840.x" is not a dotted OID`},
		{"category 0", func(d object) { pqcItem(d, "kems", 0)["category"] = 0 }, "ML-KEM-512: category must be 1 to 5"},
		{"category 6", func(d object) { pqcItem(d, "signatures", 0)["category"] = 6 }, "ML-DSA-44: category must be 1 to 5"},
		{"no standard", func(d object) { pqcItem(d, "kems", 1)["standard"] = "" }, "ML-KEM-768: standard is required"},
		{"KEM without sources", func(d object) { pqcItem(d, "kems", 2)["sources"] = []any{} },
			"pqc.kems ML-KEM-1024: no sources"},
		{"signature source over http", func(d object) { firstSource(pqcItem(d, "signatures", 0))["url"] = "http://example.org/" },
			"pqc.signatures ML-DSA-44: source 1 needs an https URL"},
		{"no classical OIDs", func(d object) { classical(d)["oids"] = []any{} }, "needs oids and names"},
		{"no classical names or prefixes", func(d object) {
			classical(d)["names"] = []any{}
			classical(d)["namePrefixes"] = []any{}
		}, "needs oids and names"},
		{"classical OID not dotted", func(d object) { classical(d)["oids"] = append(classical(d)["oids"].([]any), "1.2.x") },
			`pqc.classicalPublicKey: "1.2.x" is not a dotted OID`},
		{"classical OID is a post-quantum signature", func(d object) {
			classical(d)["oids"] = append(classical(d)["oids"].([]any), pqcItem(d, "signatures", 0)["oid"])
		}, "a post-quantum signature"},
		{"nothing without encryption", func(d object) { pqcPart(d)["unencrypted"] = []any{} }, "pqc.unencrypted is empty"},
		{"matcher without a condition", func(d object) { pqcPart(d)["unencrypted"] = append(pqcList(d, "unencrypted"), object{}) },
			"pqc.unencrypted: matcher 3: set exactly one of"},
		{"key-exchange verdict missing", func(d object) {
			vs := pqcList(d, "keyExchangeVerdicts")
			pqcPart(d)["keyExchangeVerdicts"] = vs[:len(vs)-1]
		}, "keyExchangeVerdicts must be exactly"},
		{"key-exchange verdict twice", func(d object) {
			vs := pqcList(d, "keyExchangeVerdicts")
			vs[len(vs)-1] = vs[0]
		}, "keyExchangeVerdicts must be exactly"},
		{"unknown authentication verdict", func(d object) {
			pqcPart(d)["authenticationVerdicts"] = append(pqcList(d, "authenticationVerdicts"),
				object{"id": "maybe", "label": "Maybe", "meaning": "Perhaps."})
		}, "authenticationVerdicts must be exactly"},
		{"verdict without a label", func(d object) { pqcItem(d, "keyExchangeVerdicts", 1)["label"] = "" },
			"verdict hybrid needs a label and a meaning"},
		{"authentication verdict without a meaning", func(d object) { pqcItem(d, "authenticationVerdicts", 2)["meaning"] = "" },
			"verdict psk needs a label and a meaning"},
		{"note without text", func(d object) { pqcItem(d, "notes", 0)["text"] = "" }, "note mlkem-alone has no text"},
		{"note without sources", func(d object) { pqcItem(d, "notes", 5)["sources"] = []any{} }, "note ikev1-psk: no sources"},
		{"note missing", func(d object) {
			ns := pqcList(d, "notes")
			pqcPart(d)["notes"] = ns[1:]
		}, "notes must be exactly"},
		{"no basis", func(d object) { pqcPart(d)["basis"] = []any{} }, "pqc.basis is empty"},
		{"basis id not an identifier", func(d object) { pqcItem(d, "basis", 0)["id"] = "Phase 2" },
			`basis "Phase 2" needs an id and an about`},
		{"basis without about", func(d object) { pqcItem(d, "basis", 1)["about"] = "" },
			`basis "phase2" needs an id and an about`},
		{"basis source checked after the rule set's date", func(d object) { firstSource(pqcItem(d, "basis", 2))["checked"] = "2099-01-01" },
			"basis no-encryption: source 1 was checked after the file's date"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := pqcDoc(t)
			c.edit(doc)
			err := parseDoc(t, doc)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q, want it to mention %q", err, c.want)
			}
		})
	}
}
