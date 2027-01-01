// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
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
	options        []string    // cbom-netscan:kex:options
	rounds         [][]string  // cbom-netscan:kex:additional-N
	ppk            string      // cbom-netscan:kex:ppk
	parent         string      // a phase 2's phase 1
	parents        []propProto // or several, any one of which can create its keys
	incomplete     bool        // another one is not in the CBOM
	ciphers        []string    // a phase 2's encryption and integrity algorithms
	slots          bool        // they are in the IKEv2 transform types, not in one list
	ah             bool        // it uses AH alone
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
	case p.slots:
		slots := map[string][]string{"ke": named}
		for _, n := range p.ciphers {
			slot := "encr"
			if propCiphers[n].primitive == "mac" {
				slot = "integ"
			}
			slots[slot] = append(slots[slot], "a:"+n)
		}
		pp["ikev2TransformTypes"] = slots
	case len(named)+len(p.ciphers) > 0:
		for _, n := range p.ciphers {
			named = append(named, "a:"+n)
		}
		pp["cryptoRefArray"] = named
	}
	props := []map[string]string{{"name": model.PropKexOptions, "value": strings.Join(p.options, " ")}}
	for i, r := range p.rounds {
		props = append(props, map[string]string{"name": model.PropKexAdditional(i + 1), "value": strings.Join(r, " ")})
	}
	if p.ppk != "" {
		props = append(props, map[string]string{"name": model.PropKexPPK, "value": p.ppk})
	}
	if p.ah {
		props = append(props, map[string]string{"name": "cbom-netscan:panos:ipsec-protocol:value", "value": "ah"})
	}
	if len(p.parents) > 0 {
		phase1 := map[string]string{"name": model.PropIPsecPhase1, "value": model.AnyPhase1}
		if p.incomplete {
			phase1["value"] = model.UnknownPhase1
		}
		props = append(props, phase1)
		var refs []string
		for _, ike := range p.parents {
			refs = append(refs, "p:"+ike.name)
		}
		b.deps = append(b.deps, map[string]any{"ref": "p:" + p.name, "dependsOn": refs})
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

// optClass is what an option name contributes, as docs/verdicts.md §1 says:
// a classical exchange, a NIST KEM of a category, a post-quantum KEM that is
// not a NIST standard. The oracle below uses only this table.
type optClass struct {
	classical, other, unrec bool
	cat                     int // a NIST KEM of this category, 0 if none
}

var propTable = map[string]optClass{
	"X25519": {classical: true}, "ECP-384": {classical: true}, "MODP-2048": {classical: true},
	"ML-KEM-512": {cat: 1}, "ML-KEM-768": {cat: 3}, "ML-KEM-1024": {cat: 5},
	"FRODO-976": {other: true}, "sntrup761": {other: true},
	"X25519MLKEM768":  {classical: true, cat: 3},
	"sntrup761x25519": {classical: true, other: true},
	"made-up":         {unrec: true},
}

// propCiphers are the algorithms that can protect a phase 2's traffic, and
// whether one encrypts it, or may: one that is not recognised.
var propCiphers = map[string]struct {
	primitive string
	encrypts  bool
}{
	"AES-256-CBC": {"block-cipher", true}, "AES-256-GCM": {"ae", true}, "ChaCha20": {"stream-cipher", true}, "made-up-cipher": {"unknown", true},
	"NULL": {"other", false}, "HMAC-SHA256": {"mac", false}, "NULL-MAC": {"mac", false},
}

// inClear is the verdict of a phase 2 that can send its traffic without
// encryption, from docs/verdicts.md §2, or "" when it always encrypts or nothing
// about that is recorded.
func (p propProto) inClear() string {
	switch {
	case p.ah:
		return "unencrypted"
	case !slices.Contains(p.ciphers, "NULL"):
		return ""
	case slices.ContainsFunc(p.ciphers, func(c string) bool { return propCiphers[c].encrypts }):
		return "encryption-optional"
	}
	return "unencrypted"
}

type oracleResult struct {
	verdict string
	cat     int
	notes   []string
}

// combinations are all the options that a peer can choose: one initial choice
// and one choice per round.
func (p propProto) combinations() []optClass {
	combos := []optClass{{}}
	add := func(a, b optClass) optClass {
		return optClass{classical: a.classical || b.classical, other: a.other || b.other, unrec: a.unrec || b.unrec, cat: max(a.cat, b.cat)}
	}
	for i, choices := range append([][]string{p.options}, p.rounds...) {
		var next []optClass
		for _, c := range combos {
			for _, name := range choices {
				if name == model.KexNone {
					if i == 0 {
						panic("none as an initial option")
					}
					next = append(next, c)
					continue
				}
				next = append(next, add(c, propTable[name]))
			}
		}
		combos = next
	}
	return combos
}

// oracle computes the key exchange verdict of a phase 1, TLS or SSH protocol
// from docs/verdicts.md §2 and the table above, independently of pqc.go: it
// enumerates every option a peer can choose.
func oracle(p propProto) oracleResult {
	unknown := oracleResult{verdict: "unknown"}
	tlsVer := strings.ReplaceAll(strings.ToLower(p.ver), " ", "")
	legacy := p.typ == "tls" && slices.Contains([]string{"1.2", "tlsv1.2", "1.1", "1.0"}, tlsVer)
	if legacy {
		return oracleResult{verdict: "classical"}
	}
	ike := p.typ == "ike"
	if (p.ppk != "" && (!ike || p.ver == "1")) || (len(p.rounds) > 0 && (!ike || p.ver == "1")) {
		return unknown
	}
	ppk := p.ppk
	if ike && p.ver == "" && ppk != "" {
		ppk = "unknown"
	}

	allStd, anyStd, anyAlone, allPQ, anyOther, cat := true, false, false, true, false, 0
	for _, c := range p.combinations() {
		if c.unrec {
			if ppk == "required" {
				return oracleResult{verdict: "ppk", notes: []string{"ppk"}}
			}
			return unknown
		}
		anyOther = anyOther || c.other
		if c.cat > 0 {
			anyStd = true
			anyAlone = anyAlone || !c.classical
			if cat == 0 || c.cat < cat {
				cat = c.cat
			}
		} else {
			allStd = false
		}
		allPQ = allPQ && (c.cat > 0 || c.other)
	}
	if ike && p.ver == "1" && (anyStd || anyOther) {
		return unknown
	}
	var r oracleResult
	switch {
	case allStd && anyAlone:
		r.verdict = "pq"
	case allStd:
		r.verdict = "hybrid"
	case allPQ:
		r.verdict = "other-pq"
	case ppk == "required":
		r.verdict = "ppk"
	case ppk == "unknown":
		return unknown
	case anyStd || ppk == "optional":
		r.verdict = "pq-optional"
	default:
		r.verdict = "classical"
	}
	if p.typ == "tls" && !slices.Contains([]string{"1.3", "tlsv1.3"}, tlsVer) && r.verdict != "classical" {
		return unknown
	}
	r.cat = cat
	if r.verdict == "other-pq" {
		r.cat = 0
	}
	if anyAlone {
		r.notes = append(r.notes, "mlkem-alone")
	}
	if cat == 1 {
		r.notes = append(r.notes, "lowest-category")
	}
	if anyOther {
		r.notes = append(r.notes, "other-kem")
	}
	if ppk == "required" || ppk == "optional" {
		r.notes = append(r.notes, "ppk")
	}
	mandatory := slices.ContainsFunc(p.rounds, func(r []string) bool { return !slices.Contains(r, model.KexNone) })
	if mandatory && (r.verdict == "pq" || r.verdict == "hybrid" || r.verdict == "other-pq") {
		r.notes = append(r.notes, "addke-responder")
	}
	return r
}

// oracleAny computes the key exchange verdict, and the post-quantum preshared
// key, of a phase 2 whose keys any one of the phase 1s ps can create: it applies
// the same rows to every option of each of them together.
func oracleAny(ps []propProto) (r oracleResult, ppk string) {
	allStd, allPQ, allSafe, alone, other, key, mandatory, cat := true, true, true, false, false, false, false, 0
	keys := map[string]bool{}
	for _, p := range ps {
		if oracle(p).verdict == "unknown" {
			return oracleResult{verdict: "unknown"}, ""
		}
		set := p.ppk
		if p.ver == "" && set != "" {
			set = "unknown"
		}
		keys[set], ppk = true, set
		key = key || set == "required" || set == "optional"
		mandatory = mandatory || slices.ContainsFunc(p.rounds, func(r []string) bool { return !slices.Contains(r, model.KexNone) })
		combos := p.combinations()
		if slices.ContainsFunc(combos, func(c optClass) bool { return c.unrec }) {
			allStd, allPQ = false, false // the required key alone protects it
			continue
		}
		for _, c := range combos {
			allStd = allStd && c.cat > 0
			allPQ = allPQ && (c.cat > 0 || c.other)
			allSafe = allSafe && (c.cat > 0 || c.other || set == "required")
			alone = alone || c.cat > 0 && !c.classical
			other = other || c.other
			if c.cat > 0 && (cat == 0 || c.cat < cat) {
				cat = c.cat
			}
		}
	}
	switch {
	case len(keys) == 1:
	case keys["unknown"]:
		ppk = "unknown"
	default:
		ppk = "optional"
	}
	r.cat = cat
	switch {
	case allStd && alone:
		r.verdict = "pq"
	case allStd:
		r.verdict = "hybrid"
	case allPQ:
		r.verdict, r.cat = "other-pq", 0
	case allSafe:
		r.verdict = "ppk"
	case cat > 0 || key:
		r.verdict = "pq-optional"
	default:
		r.verdict = "classical"
	}
	for note, when := range map[string]bool{"mlkem-alone": alone, "lowest-category": cat == 1, "other-kem": other, "ppk": key,
		"addke-responder": mandatory && (allStd || allPQ)} {
		if when {
			r.notes = append(r.notes, note)
		}
	}
	slices.Sort(r.notes)
	return r, ppk
}

// TestPQCProperties generates TLS, SSH and IKE protocols (IKEv1, IKEv2 and
// unknown versions, KEMs as initial options, RFC 9370 rounds, every RFC 8784
// PPK setting), checks each verdict, category and note against the
// independent oracle above, and checks the properties of docs/verdicts.md
// §4. A failure means a verdict can look better than the configuration
// allows, or depends on how the configuration is written.
func TestPQCProperties(t *testing.T) {
	rng := rand.New(rand.NewPCG(2026, 1206))
	b := &propBuilder{}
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
	for _, name := range slices.Sorted(maps.Keys(propCiphers)) {
		b.alg(name, propCiphers[name].primitive, "")
	}
	classical := []string{"X25519", "ECP-384", "MODP-2048"}
	tlsPool := []string{"X25519", "ECP-384", "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768", "sntrup761x25519", "FRODO-976"}
	ikePool := []string{"ECP-384", "MODP-2048", "X25519", "ML-KEM-768"}
	roundPool := []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "FRODO-976", "sntrup761", model.KexNone}
	subset := func(pool []string, lo, hi int) []string {
		s := slices.Clone(pool)
		rng.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
		return s[:lo+rng.IntN(hi-lo+1)]
	}
	pick := func(vs ...string) string { return vs[rng.IntN(len(vs))] }
	// protect gives a phase 2 what protects its traffic: nothing recorded, AH,
	// ciphers, NULL encryption, or both.
	protect := func(p propProto) propProto {
		integrity := []string{"HMAC-SHA256", "NULL-MAC"}
		ciphers := []string{"AES-256-CBC", "AES-256-GCM", "ChaCha20", "made-up-cipher"}
		switch rng.IntN(8) {
		case 0:
		case 1:
			p.ah, p.ciphers = true, []string{"HMAC-SHA256"}
		case 2:
			p.ciphers = append([]string{"NULL"}, subset(integrity, 1, 2)...)
		case 3:
			p.ciphers = append(append([]string{"NULL"}, subset(ciphers, 1, 2)...), subset(integrity, 0, 2)...)
		default:
			p.ciphers = append(subset(ciphers, 1, 3), subset(integrity, 0, 2)...)
		}
		rng.Shuffle(len(p.ciphers), func(i, j int) { p.ciphers[i], p.ciphers[j] = p.ciphers[j], p.ciphers[i] })
		p.slots = len(p.ciphers) > 0 && rng.IntN(2) == 0
		return p
	}

	type check struct {
		kind          string
		base, variant propProto
	}
	var all, bases []propProto
	var checks []check
	emit := func(p propProto) {
		b.proto(p)
		all = append(all, p)
	}
	variant := func(kind string, base, v propProto) {
		emit(v)
		checks = append(checks, check{kind, base, v})
	}
	for i := range 1200 {
		var p propProto
		switch i % 6 {
		case 0:
			p = propProto{typ: "tls", ver: pick("1.3", "1.3", "TLSv1.3", "", "1.2 1.3"), options: subset(tlsPool, 1, 4)}
		case 1:
			p = propProto{typ: "ssh", options: subset(tlsPool, 1, 4)}
		case 2:
			p = propProto{typ: "tls", ver: pick("1.2", "TLSv1.2"), options: subset(tlsPool, 1, 3)}
		default:
			p = propProto{typ: "ike", ver: []string{"2", "", "1"}[i%6-3], options: subset(ikePool, 1, 2)}
			if p.ver != "1" || rng.IntN(4) == 0 {
				for range rng.IntN(3) {
					p.rounds = append(p.rounds, subset(roundPool, 1, 3))
				}
				p.ppk = pick("", "", "required", "optional", "unknown")
			}
		}
		p.name = fmt.Sprintf("%s-%d", p.typ, i)
		emit(p)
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

		if p.typ == "ike" && p.ver == "2" {
			for _, ppk := range []string{"", "optional", "required"} {
				v := p.clone("-ppk-" + ppk)
				v.ppk = ppk
				variant("ppk-"+ppk, p, v)
			}
		}
		if p.typ == "ike" {
			v := propProto{name: p.name + "-phase2", typ: "ipsec", parent: p.name, options: []string{model.KexNone}}
			if rng.IntN(2) == 0 {
				v.options = subset(classical, 1, 2)
				if p.ver != "1" && rng.IntN(2) == 0 {
					v.rounds = [][]string{subset(roundPool, 1, 2)}
				}
			}
			variant("phase2", p, protect(v))
		}
	}

	// Phase 2s with a choice of two or three phase 1s.
	var ikes, choices []propProto
	for _, p := range all {
		if p.typ == "ike" {
			ikes = append(ikes, p)
		}
	}
	for i := range 5000 {
		p := protect(propProto{name: fmt.Sprintf("choice-%d", i), typ: "ipsec", options: []string{model.KexNone}})
		for range 2 + rng.IntN(2) {
			if q := ikes[rng.IntN(len(ikes))]; !slices.ContainsFunc(p.parents, func(o propProto) bool { return o.name == q.name }) {
				p.parents = append(p.parents, q)
			}
		}
		if len(p.parents) > 1 {
			b.proto(p)
			choices = append(choices, p)
		}
		if i%10 == 0 {
			p.name, p.incomplete = p.name+"-incomplete", true
			b.proto(p)
			choices = append(choices, p)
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

	// Every protocol but the phase 2s matches the oracle.
	failures := 0
	for _, p := range all {
		if p.typ == "ipsec" {
			continue
		}
		k, want := got[p.name].KeyExchange, oracle(p)
		if k.Verdict != want.verdict || k.NISTCategory != want.cat || !slices.Equal(k.Notes, want.notes) {
			if failures++; failures <= 20 {
				t.Errorf("%s %s %q options %q rounds %q ppk %q: got %s cat %d notes %q, want %s cat %d notes %q (reason %q)",
					p.name, p.typ, p.ver, p.options, p.rounds, p.ppk, k.Verdict, k.NISTCategory, k.Notes, want.verdict, want.cat, want.notes, k.Reason)
			}
		}
	}

	// The generator must reach every verdict, or the checks prove little.
	seen, seenPhase2, seenAny := map[string]int{}, map[string]int{}, map[string]int{}
	for _, p := range bases {
		seen[got[p.name].KeyExchange.Verdict]++
	}
	for _, p := range all {
		if p.typ == "ipsec" {
			seenPhase2[got[p.name].KeyExchange.Verdict]++
		}
	}
	for _, p := range choices {
		k := got[p.name].KeyExchange
		if p.incomplete {
			// Whatever the others are, it could be the missing one.
			want := cmp.Or(p.inClear(), "unknown")
			if a := got[p.name].Authentication; k.Verdict != want || k.NISTCategory != 0 || a.Verdict != "unknown" || got[p.name].FromPhase1 != "" {
				t.Errorf("one of %+v, or one that is missing, ciphers %q: got %s cat %d, authentication %s, from %q; want %s, and unknown", p.parents, p.ciphers, k.Verdict, k.NISTCategory, a.Verdict, got[p.name].FromPhase1, want)
			}
			continue
		}
		seenAny[k.Verdict]++
		want, ppk := oracleAny(p.parents)
		if v := p.inClear(); v != "" {
			want = oracleResult{verdict: v}
		}
		notes := slices.Sorted(slices.Values(k.Notes))
		if k.Verdict != want.verdict || k.NISTCategory != want.cat || k.PPK != ppk || !slices.Equal(notes, want.notes) || len(got[p.name].OrPhase1) != len(p.parents)-1 {
			if failures++; failures <= 20 {
				t.Errorf("any one of %+v: got %s cat %d ppk %q notes %q, want %s cat %d ppk %q notes %q (reason %q)",
					p.parents, k.Verdict, k.NISTCategory, k.PPK, notes, want.verdict, want.cat, ppk, want.notes, k.Reason)
			}
		}
	}
	for _, v := range rules.KeyExchangeVerdicts {
		// Only a phase 2 can be without encryption.
		if (seen[v] > 0) == rules.InClear(v) || seenPhase2[v] < 5 || seenAny[v] < 5 {
			t.Errorf("no generated case, or too few of a phase 2 or of one with a choice of phase 1s, is %s (got %v, %v, %v); widen the generator", v, seen, seenPhase2, seenAny)
		}
	}

	rank := func(v string) int { return slices.Index(rules.KeyExchangeVerdicts, v) }
	// notBetter: a known verdict is never better than the base's, and an
	// unknown base claims no protection afterwards either (unknown, or
	// classical: a TLS protocol of unknown version with a classical option
	// added is classical whatever its version). Becoming unknown is allowed:
	// unknown-version IKE with a PPK turns hybrid into unknown when a
	// classical option is added, since RFC 8784 may or may not apply.
	notBetter := func(base, v string) bool {
		if base == "unknown" {
			return v == "unknown" || v == "classical"
		}
		return v == "unknown" || rank(v) >= rank(base)
	}
	for _, c := range checks {
		bk, vk := got[c.base.name].KeyExchange, got[c.variant.name].KeyExchange
		desc := fmt.Sprintf("%s: %s %q %q ppk %q is %s, %s %q %q ppk %q is %s", c.kind,
			c.base.name, c.base.options, c.base.rounds, c.base.ppk, bk.Verdict,
			c.variant.name, c.variant.options, c.variant.rounds, c.variant.ppk, vk.Verdict)
		switch c.kind {
		case "add-classical", "add-none":
			if !notBetter(bk.Verdict, vk.Verdict) {
				t.Errorf("%s: the verdict improved", desc)
			}
		case "add-unrecognised":
			// Fail closed, except where the verdict does not depend on the
			// options: TLS 1.2 is classical whatever they are, and a required
			// PPK protects whatever is negotiated.
			want := "unknown"
			switch {
			case c.base.typ == "tls" && oracle(c.base).verdict == "classical" && oracle(propProto{typ: "tls", ver: c.base.ver, options: []string{"ML-KEM-768"}}).verdict == "classical":
				want = "classical"
			case c.base.ppk == "required" && c.base.typ == "ike" && c.base.ver == "2":
				want = "ppk"
			}
			if vk.Verdict != want {
				t.Errorf("%s, want %s", desc, want)
			}
		case "reordered":
			if vk.Verdict != bk.Verdict || vk.NISTCategory != bk.NISTCategory || !slices.Equal(vk.Notes, bk.Notes) {
				t.Errorf("%s (category %d, %d; notes %q, %q): the order of the options changed the result", desc, bk.NISTCategory, vk.NISTCategory, bk.Notes, vk.Notes)
			}
		case "ppk-", "ppk-optional", "ppk-required":
			// Weakening the PPK never improves the verdict, and an optional
			// PPK changes only classical into pq-optional.
			none := got[c.base.name+"-ppk-"].KeyExchange.Verdict
			opt := got[c.base.name+"-ppk-optional"].KeyExchange.Verdict
			req := got[c.base.name+"-ppk-required"].KeyExchange.Verdict
			if c.kind == "ppk-required" {
				if !notBetter(req, opt) || !notBetter(opt, none) {
					t.Errorf("%s: required %s, optional %s, none %s; weakening the PPK improved the verdict", desc, req, opt, none)
				}
				if want := map[bool]string{true: "pq-optional", false: none}[none == "classical"]; opt != want {
					t.Errorf("%s: optional PPK gives %s with %s without, want %s", desc, opt, none, want)
				}
			}
		case "phase2":
			p2, want := got[c.variant.name], cmp.Or(c.variant.inClear(), bk.Verdict)
			if vk.Verdict != want || p2.FromPhase1 != c.base.name {
				t.Errorf("%s (from phase 1 %q), ciphers %q, AH %t: want %s", desc, p2.FromPhase1, c.variant.ciphers, c.variant.ah, want)
			}
			if rules.InClear(want) && (vk.NISTCategory != 0 || len(vk.Notes) != 0 || vk.Reason != "") {
				t.Errorf("%s: category %d, notes %q, reason %q; a tunnel without encryption has none", desc, vk.NISTCategory, vk.Notes, vk.Reason)
			}
		}
	}
}
