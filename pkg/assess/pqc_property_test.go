// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// propProto is one generated protocol, as cbom-netscan records it.
type propProto struct {
	name, typ, ver string
	options        []string   // cbom-netscan:kex:options
	rounds         [][]string // cbom-netscan:kex:additional-N
	ppk            string     // cbom-netscan:kex:ppk
	parent         string     // a phase 2's phase 1
}

func (p propProto) clone(suffix string) propProto {
	q := p
	q.name += suffix
	q.options = slices.Clone(p.options)
	q.rounds = nil
	for _, r := range p.rounds {
		q.rounds = append(q.rounds, slices.Clone(r))
	}
	return q
}

// propBuilder writes a CycloneDX 1.6 CBOM from generated protocols.
type propBuilder struct {
	comps  []map[string]any
	deps   []map[string]any
	protos int
}

func (b *propBuilder) alg(name, primitive, oid string, parts ...string) {
	cp := map[string]any{"assetType": "algorithm", "algorithmProperties": map[string]any{"primitive": primitive}}
	if oid != "" {
		cp["oid"] = oid
	}
	b.comps = append(b.comps, map[string]any{"bom-ref": "a:" + name, "type": "cryptographic-asset", "name": name, "cryptoProperties": cp})
	if len(parts) > 0 {
		var refs []string
		for _, p := range parts {
			refs = append(refs, "a:"+p)
		}
		b.deps = append(b.deps, map[string]any{"ref": "a:" + name, "dependsOn": refs})
	}
}

func (b *propBuilder) proto(p propProto) {
	var named []string
	for _, n := range slices.Concat(append([][]string{p.options}, p.rounds...)...) {
		if n != model.KexNone && !slices.Contains(named, "a:"+n) {
			named = append(named, "a:"+n)
		}
	}
	pp := map[string]any{"type": p.typ}
	if p.ver != "" {
		pp["version"] = p.ver
	}
	switch {
	case p.typ == "ike":
		pp["ikev2TransformTypes"] = map[string]any{"ke": named, "auth": []string{"a:RSA-2048"}}
	case len(named) > 0:
		pp["cryptoRefArray"] = named
	}
	props := []map[string]string{{"name": model.PropKexOptions, "value": strings.Join(p.options, " ")}}
	for i, r := range p.rounds {
		props = append(props, map[string]string{"name": model.PropKexAdditional(i + 1), "value": strings.Join(r, " ")})
	}
	if p.ppk != "" {
		props = append(props, map[string]string{"name": model.PropKexPPK, "value": p.ppk})
	}
	b.comps = append(b.comps, map[string]any{
		"bom-ref": "p:" + p.name, "type": "cryptographic-asset", "name": p.name,
		"cryptoProperties": map[string]any{"assetType": "protocol", "protocolProperties": pp},
		"properties":       props,
	})
	if p.parent != "" {
		b.deps = append(b.deps, map[string]any{"ref": "p:" + p.name, "dependsOn": []string{"p:" + p.parent}})
	}
	b.protos++
}

func (b *propBuilder) cbom(t *testing.T) *CBOM {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata":   map[string]any{"tools": map[string]any{"components": []map[string]any{{"type": "application", "name": "cbom-netscan", "version": "test"}}}},
		"components": b.comps, "dependencies": b.deps,
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := Read(data)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The properties of docs/verdicts.md §4, over generated TLS 1.3 groups and
// IKEv2 proposals with RFC 9370 rounds and RFC 8784 PPKs. A failure means a
// verdict can look better than the configuration allows, or depends on how
// the configuration is written.
func TestPQCProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(2026, 1206))
	b := &propBuilder{}
	classical := []string{"X25519", "ECP-384", "MODP-2048"}
	b.alg("X25519", "key-agree", "1.3.101.110")
	b.alg("ECP-384", "key-agree", "")
	b.alg("MODP-2048", "key-agree", "")
	b.alg("ML-KEM-512", "kem", "2.16.840.1.101.3.4.4.1")
	b.alg("ML-KEM-768", "kem", "2.16.840.1.101.3.4.4.2")
	b.alg("ML-KEM-1024", "kem", "2.16.840.1.101.3.4.4.3")
	b.alg("FRODO-976", "kem", "")
	b.alg("sntrup761", "kem", "")
	b.alg("X25519MLKEM768", "combiner", "", "X25519", "ML-KEM-768")
	b.alg("sntrup761x25519", "combiner", "", "sntrup761", "X25519")
	b.alg("made-up", "unknown", "")
	b.alg("RSA-2048", "pke", "1.2.840.113549.1.1.1")
	tlsPool := []string{"X25519", "ECP-384", "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "sntrup761x25519", "FRODO-976"}
	roundPool := []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "FRODO-976", "sntrup761", model.KexNone}
	subset := func(pool []string, lo, hi int) []string {
		s := slices.Clone(pool)
		rng.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
		return s[:lo+rng.IntN(hi-lo+1)]
	}

	type check struct {
		kind          string
		base, variant propProto
	}
	var bases []propProto
	var checks []check
	variant := func(kind string, base, v propProto) {
		b.proto(v)
		checks = append(checks, check{kind, base, v})
	}
	for i := range 300 {
		var p propProto
		if i%2 == 0 {
			p = propProto{name: fmt.Sprintf("tls-%d", i), typ: "tls", ver: "1.3", options: subset(tlsPool, 1, 4)}
		} else {
			p = propProto{name: fmt.Sprintf("ike-%d", i), typ: "ike", ver: "2", options: subset(classical, 1, 2)}
			for range rng.IntN(3) {
				p.rounds = append(p.rounds, subset(roundPool, 1, 3))
			}
			switch rng.IntN(5) {
			case 0:
				p.ppk = "required"
			case 1:
				p.ppk = "optional"
			}
		}
		b.proto(p)
		bases = append(bases, p)

		for _, c := range classical {
			if !slices.Contains(p.options, c) {
				v := p.clone("-add-classical")
				v.options = append(v.options, c)
				variant("add-classical", p, v)
				break
			}
		}
		for j, r := range p.rounds {
			if !slices.Contains(r, model.KexNone) {
				v := p.clone("-add-none")
				v.rounds[j] = append(v.rounds[j], model.KexNone)
				variant("add-none", p, v)
				break
			}
		}
		v := p.clone("-add-unrecognised")
		v.options = append(v.options, "made-up")
		variant("add-unrecognised", p, v)

		v = p.clone("-reordered")
		slices.Reverse(v.options)
		for _, r := range v.rounds {
			slices.Reverse(r)
		}
		variant("reordered", p, v)

		if p.typ == "ike" {
			v := propProto{name: p.name + "-phase2", typ: "ipsec", parent: p.name, options: []string{model.KexNone}}
			if rng.IntN(2) == 0 {
				v.options = subset(classical, 1, 2)
				if rng.IntN(2) == 0 {
					v.rounds = [][]string{subset(roundPool, 1, 2)}
				}
			}
			variant("phase2", p, v)
		}
	}

	r := Run(b.cbom(t), []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
	got := map[string]ProtocolResult{}
	for _, p := range r.Protocols {
		got[p.Name] = p
	}
	if len(got) != b.protos {
		t.Fatalf("%d protocols assessed, want %d", len(got), b.protos)
	}

	// The generator must reach every verdict, or the properties prove little.
	seen := map[string]int{}
	for _, p := range bases {
		seen[got[p.name].KeyExchange.Verdict]++
	}
	for _, v := range []string{"pq", "hybrid", "other-pq", "ppk", "pq-optional", "classical"} {
		if seen[v] == 0 {
			t.Errorf("no generated case is %s (got %v); widen the generator", v, seen)
		}
	}

	rank := func(v string) int { return slices.Index(rules.KeyExchangeVerdicts, v) }
	for _, c := range checks {
		bk, vk := got[c.base.name].KeyExchange, got[c.variant.name].KeyExchange
		desc := fmt.Sprintf("%s: %s %q %q ppk %q is %s, %s %q %q is %s", c.kind,
			c.base.name, c.base.options, c.base.rounds, c.base.ppk, bk.Verdict,
			c.variant.name, c.variant.options, c.variant.rounds, vk.Verdict)
		switch c.kind {
		case "add-classical", "add-none":
			// Never better; unknown stays unknown, and a recognised option
			// does not make a known verdict unknown.
			if (bk.Verdict == "unknown") != (vk.Verdict == "unknown") || rank(vk.Verdict) < rank(bk.Verdict) {
				t.Errorf("%s: the verdict improved or became unknown", desc)
			}
		case "add-unrecognised":
			want := "unknown"
			if c.base.ppk == "required" {
				want = "ppk"
			}
			if vk.Verdict != want {
				t.Errorf("%s, want %s", desc, want)
			}
		case "reordered":
			if vk.Verdict != bk.Verdict || vk.NISTCategory != bk.NISTCategory || !slices.Equal(vk.Notes, bk.Notes) {
				t.Errorf("%s (category %d, %d; notes %q, %q): the order of the options changed the result", desc, bk.NISTCategory, vk.NISTCategory, bk.Notes, vk.Notes)
			}
		case "phase2":
			if p2 := got[c.variant.name]; vk.Verdict != bk.Verdict || p2.FromPhase1 != c.base.name {
				t.Errorf("%s (from phase 1 %q): a phase 2 must have its phase 1's verdict", desc, p2.FromPhase1)
			}
		}
	}
}
