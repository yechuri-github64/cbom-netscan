// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"fmt"
	"slices"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// The pqc verdict logic (docs/proposals/assess.md §4). It reads the
// CycloneDX fields and the vendor-neutral cbom-netscan:kex: properties
// (MAPPING.md §4.5); where they do not settle a verdict, the verdict is
// unknown, never a guess. A wrong post-quantum verdict either way is a
// security bug (docs/PLAN.md §7 S13).

// ProtocolResult is the pqc verdict for one protocol component.
type ProtocolResult struct {
	BOMRef         string     `json:"bomRef"`
	Name           string     `json:"name"`
	Type           string     `json:"type"`
	Version        string     `json:"version,omitempty"`
	KeyExchange    KexResult  `json:"keyExchange"`
	Authentication AuthResult `json:"authentication"`
	// FromPhase1 names the phase 1 whose verdict an IPsec phase 2 takes
	// (§4.4), when it does.
	FromPhase1 string     `json:"fromPhase1,omitempty"`
	Lines      *LineRange `json:"lines,omitempty"`
	// Defaults names the firmware defaults table the protocol's settings
	// come from, when the CBOM records one and no line is configured.
	Defaults string `json:"defaults,omitempty"`
}

// LineRange is the first and last configuration line of a protocol.
type LineRange struct {
	First int `json:"first"`
	Last  int `json:"last"`
}

// KexResult is the key exchange verdict of a protocol.
type KexResult struct {
	Verdict      string `json:"verdict"`
	Label        string `json:"label"`
	NISTCategory int    `json:"nistCategory,omitempty"`
	// Offered are the options as recorded (kex:options), Rounds the RFC 9370
	// additional rounds; Options are the combinations a peer can negotiate.
	Offered []string    `json:"offered,omitempty"`
	Rounds  [][]string  `json:"additionalRounds,omitempty"`
	PPK     string      `json:"ppk,omitempty"`
	Options []KexOption `json:"options"`
	Notes   []string    `json:"notes"`
	Reason  string      `json:"reason,omitempty"`
	noOwn   bool        // a phase 2 without PFS: no key exchange of its own
}

// KexOption is one combination a peer can negotiate.
type KexOption struct {
	Algorithms   []string `json:"algorithms"`
	Class        string   `json:"class"` // pq, hybrid, classical, or unrecognised
	NISTCategory int      `json:"nistCategory,omitempty"`
}

// AuthResult is the authentication verdict of a protocol.
type AuthResult struct {
	Verdict      string   `json:"verdict"`
	Label        string   `json:"label"`
	NISTCategory int      `json:"nistCategory,omitempty"`
	Algorithms   []string `json:"algorithms"`
	Certificates []string `json:"certificates,omitempty"`
	Reason       string   `json:"reason,omitempty"`
}

// maxOptions bounds the combinations of an IKEv2 tunnel's groups and
// additional rounds, so a crafted CBOM cannot make the count explode.
const maxOptions = 4096

// piece is what one option, or part of one, contributes.
type piece struct {
	std       bool // a NIST-standardised post-quantum KEM
	classical bool // a classical key exchange
	other     bool // a post-quantum KEM that is not a NIST standard
	unrec     bool // something not recognised
	cat       int  // the lowest category of its standard KEMs, 0 if none
	names     []string
	others    []string // names of the other KEMs
	why       string   // for unrec: why
}

func (p piece) add(q piece) piece {
	p.std, p.classical, p.other, p.unrec = p.std || q.std, p.classical || q.classical, p.other || q.other, p.unrec || q.unrec
	if q.cat > 0 && (p.cat == 0 || q.cat < p.cat) {
		p.cat = q.cat
	}
	p.names = append(slices.Clone(p.names), q.names...)
	p.others = append(slices.Clone(p.others), q.others...)
	if p.why == "" {
		p.why = q.why
	}
	return p
}

func (p piece) class() string {
	switch {
	case p.unrec:
		return "unrecognised"
	case p.std && p.classical:
		return "hybrid"
	case p.std:
		return "pq"
	}
	return "classical"
}

type pqcRun struct {
	c    *CBOM
	d    *rules.PQCData
	kex  map[*Component]KexResult
	auth map[*Component]AuthResult
}

// runPQC gives every protocol component its verdicts, ordered by name and
// bom-ref.
func runPQC(c *CBOM, rs *rules.RuleSet) []ProtocolResult {
	r := &pqcRun{c: c, d: rs.PQC, kex: map[*Component]KexResult{}, auth: map[*Component]AuthResult{}}
	out := []ProtocolResult{}
	for _, comp := range c.Components {
		if comp.AssetType != "protocol" {
			continue
		}
		res := ProtocolResult{BOMRef: comp.Ref, Name: comp.Name, Type: comp.ProtoType, Version: comp.ProtoVer}
		if comp.ProtoType == "ipsec" {
			res.KeyExchange, res.Authentication, res.FromPhase1 = r.phase2(comp)
		} else {
			res.KeyExchange, res.Authentication = r.kexFor(comp), r.authFor(comp)
		}
		res.KeyExchange.Label = rules.Label(r.d.KeyExchange, res.KeyExchange.Verdict)
		res.Authentication.Label = rules.Label(r.d.Authentication, res.Authentication.Verdict)
		res.Lines, res.Defaults = lines(comp)
		out = append(out, res)
	}
	slices.SortStableFunc(out, func(a, b ProtocolResult) int {
		if n := strings.Compare(a.Name, b.Name); n != 0 {
			return n
		}
		return strings.Compare(a.BOMRef, b.BOMRef)
	})
	return out
}

// classify says what an algorithm component contributes to a key exchange.
// A combiner's parts are followed one level only, so a reference cycle
// cannot loop.
func (r *pqcRun) classify(comp *Component, depth int) piece {
	switch comp.Primitive {
	case "kem":
		if a, ok := r.d.KEM(comp.OID, comp.Name); ok {
			return piece{std: true, cat: a.Category, names: []string{comp.Name}}
		}
		return piece{other: true, names: []string{comp.Name}, others: []string{comp.Name}}
	case "key-agree":
		return piece{classical: true, names: []string{comp.Name}}
	case "combiner":
		unrec := piece{unrec: true, names: []string{comp.Name}, why: fmt.Sprintf("the parts of %s are not recorded or not recognised", comp.Name)}
		if depth > 0 || len(comp.DependsOn) == 0 {
			return unrec
		}
		p := piece{}
		for _, ref := range comp.DependsOn {
			part := r.c.Get(ref)
			if part == nil || part.AssetType != "algorithm" {
				return unrec
			}
			q := r.classify(part, depth+1)
			if q.unrec {
				return unrec
			}
			p = p.add(q)
		}
		p.names = []string{comp.Name}
		return p
	}
	return piece{unrec: true, names: []string{comp.Name}, why: fmt.Sprintf("%s is not a recognised key exchange", comp.Name)}
}

// keyExchangeComponents are the algorithms a protocol references for key
// exchange, and the parts of the combiners among them.
func (r *pqcRun) keyExchangeComponents(p *Component) []*Component {
	var out []*Component
	add := func(c *Component) {
		if c != nil && c.AssetType == "algorithm" && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	for _, ref := range append(slices.Clone(p.Refs), p.IKEKE...) {
		c := r.c.Get(ref)
		add(c)
		if c != nil && c.Primitive == "combiner" {
			for _, part := range c.DependsOn {
				add(r.c.Get(part))
			}
		}
	}
	return out
}

// resolve turns an option name from a kex: property into what it
// contributes, looking only among the protocol's own references.
func (r *pqcRun) resolve(p *Component, name string) piece {
	if name == model.KexUnknown {
		return piece{unrec: true, names: []string{name}, why: "an option is not recognised by the tool that made the CBOM"}
	}
	var found []*Component
	for _, c := range r.keyExchangeComponents(p) {
		if c.Name == name {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		return piece{unrec: true, names: []string{name}, why: fmt.Sprintf("option %s matches %d of the protocol's components, not one", clip(name, 80), len(found))}
	}
	return r.classify(found[0], 0)
}

// kexFor computes, once per protocol, its own key exchange verdict.
func (r *pqcRun) kexFor(p *Component) KexResult {
	if k, ok := r.kex[p]; ok {
		return k
	}
	k := r.computeKex(p)
	r.kex[p] = k
	return k
}

func (r *pqcRun) computeKex(p *Component) KexResult {
	k := KexResult{Options: []KexOption{}, Notes: []string{}}
	k.PPK = p.Properties[model.PropKexPPK]

	var initial []piece
	var rounds [][]piece
	if v, ok := p.Properties[model.PropKexOptions]; ok {
		k.Offered = strings.Fields(v)
		if len(k.Offered) == 1 && k.Offered[0] == model.KexNone {
			k.noOwn = true
			k.Verdict = "unknown" // replaced by the phase 1's verdict for a phase 2
			k.Reason = "the protocol records no key exchange of its own"
			return k
		}
		for _, name := range k.Offered {
			initial = append(initial, r.resolve(p, name))
		}
		for n := 1; n <= 7; n++ {
			v, ok := p.Properties[model.PropKexAdditional(n)]
			if !ok {
				continue
			}
			names := strings.Fields(v)
			k.Rounds = append(k.Rounds, names)
			var round []piece
			for _, name := range names {
				if name == model.KexNone {
					round = append(round, piece{names: []string{}})
					continue
				}
				round = append(round, r.resolve(p, name))
			}
			if len(round) == 0 {
				round = []piece{{unrec: true, why: fmt.Sprintf("additional round %d lists no option", n)}}
			}
			rounds = append(rounds, round)
		}
	} else {
		// No kex: properties (another tool, or cbom-netscan 0.3): only a
		// protocol whose key exchange references are all classical can be
		// judged; with a KEM or combiner among them, which options a peer
		// can choose is not recorded.
		for _, c := range r.keyExchangeComponents(p) {
			switch c.Primitive {
			case "key-agree":
				k.Offered = append(k.Offered, c.Name)
				initial = append(initial, r.classify(c, 0))
			case "kem", "combiner":
				k.Verdict, k.Reason = "unknown", "the CBOM lists post-quantum or hybrid key exchange but not which options a peer can choose (no cbom-netscan:kex:options)"
				return k
			}
		}
		if len(initial) == 0 {
			k.Verdict, k.Reason = "unknown", "the CBOM does not record the key exchange"
			return k
		}
	}

	options := make([]piece, len(initial))
	copy(options, initial)
	for _, round := range rounds {
		var next []piece
		for _, o := range options {
			for _, choice := range round {
				next = append(next, o.add(choice))
			}
		}
		if len(next) > maxOptions {
			k.Verdict, k.Reason = "unknown", fmt.Sprintf("more than %d combinations of key exchange options", maxOptions)
			return k
		}
		options = next
	}

	allStd, anyStd, anyAlone, anyUnrec, anyOther, mandatoryRound := len(options) > 0, false, false, false, false, false
	cat := 0
	for _, o := range options {
		k.Options = append(k.Options, KexOption{Algorithms: o.names, Class: o.class(), NISTCategory: o.cat})
		switch {
		case o.unrec:
			anyUnrec = true
			if k.Reason == "" {
				k.Reason = o.why
			}
		case o.std:
			anyStd = true
			anyAlone = anyAlone || !o.classical
			if cat == 0 || o.cat < cat {
				cat = o.cat
			}
		default:
			allStd = false
		}
		anyOther = anyOther || o.other
	}
	for _, round := range k.Rounds {
		mandatoryRound = mandatoryRound || !slices.Contains(round, model.KexNone)
	}

	switch {
	case anyUnrec || len(options) == 0:
		k.Verdict = "unknown"
		if k.PPK == "required" {
			k.Verdict, k.Reason = "ppk", ""
		}
		if k.Reason == "" && k.Verdict == "unknown" {
			k.Reason = "the CBOM does not record the key exchange"
		}
	case allStd && anyAlone:
		k.Verdict = "pq"
	case allStd:
		k.Verdict = "hybrid"
	case k.PPK == "required":
		k.Verdict = "ppk"
	case anyStd || k.PPK == "optional":
		k.Verdict = "pq-offered"
	case k.PPK == model.KexUnknown:
		k.Verdict, k.Reason = "unknown", "whether an RFC 8784 post-quantum preshared key applies is not known (the IKE version is unknown)"
	default:
		k.Verdict = "classical"
	}
	if k.Verdict != "unknown" {
		k.Reason = ""
		k.NISTCategory = cat
	}

	if anyAlone && !anyUnrec {
		k.Notes = append(k.Notes, "mlkem-alone")
	}
	if cat == 1 && !anyUnrec {
		k.Notes = append(k.Notes, "lowest-category")
	}
	if anyOther {
		k.Notes = append(k.Notes, "other-kem")
	}
	if k.PPK == "required" || k.PPK == "optional" {
		k.Notes = append(k.Notes, "ppk")
	}
	if k.Verdict == "hybrid" && mandatoryRound {
		k.Notes = append(k.Notes, "addke-responder")
	}
	return k
}

// kexRank orders verdicts for combining a phase 2 with its phase 1: the
// protected ones (pq, hybrid; ppk, which needs a strong key, just below),
// then pq-offered, then classical. unknown is handled apart.
var kexRank = map[string]int{"pq": 4, "hybrid": 4, "ppk": 3, "pq-offered": 2, "classical": 1}

// phase2 gives an IPsec phase 2 the better of its phase 1's verdict and its
// own (§4.4), and its phase 1's authentication.
func (r *pqcRun) phase2(p *Component) (KexResult, AuthResult, string) {
	var parent *Component
	for _, ref := range p.DependsOn {
		if c := r.c.Get(ref); c != nil && c.AssetType == "protocol" && c.ProtoType == "ike" {
			parent = c
			break
		}
	}
	own := r.kexFor(p)
	if parent == nil {
		auth := AuthResult{Verdict: "unknown", Algorithms: []string{}, Reason: "the phase 1 is not in the CBOM"}
		if own.noOwn || own.Verdict == "unknown" || kexRank[own.Verdict] < 3 {
			own.Verdict, own.Reason, own.NISTCategory = "unknown", "the phase 1 is not in the CBOM, and the phase 2 has no protected key exchange of its own", 0
		}
		return own, auth, ""
	}
	p1, auth := r.kexFor(parent), r.authFor(parent)
	take := func(k KexResult) (KexResult, AuthResult, string) {
		k.Offered, k.Rounds, k.Options = own.Offered, own.Rounds, own.Options
		k.noOwn = own.noOwn
		return k, auth, parent.Name
	}
	switch {
	case own.noOwn:
		return take(p1)
	case own.Verdict == "unknown":
		if kexRank[p1.Verdict] >= 3 {
			return take(p1)
		}
		own.Reason = "neither the phase 1 nor the phase 2's own key exchange is known to be protected"
		return own, auth, ""
	case p1.Verdict == "unknown":
		if kexRank[own.Verdict] >= 3 {
			return own, auth, ""
		}
		own.Verdict, own.NISTCategory = "unknown", 0
		own.Reason = "the phase 1's key exchange is unknown, and the phase 2's own is not protected"
		return own, auth, ""
	case kexRank[p1.Verdict] > kexRank[own.Verdict]:
		return take(p1)
	}
	return own, auth, ""
}

// authFor computes, once per protocol, its authentication verdict.
func (r *pqcRun) authFor(p *Component) AuthResult {
	if a, ok := r.auth[p]; ok {
		return a
	}
	a := r.computeAuth(p)
	r.auth[p] = a
	return a
}

func (r *pqcRun) computeAuth(p *Component) AuthResult {
	a := AuthResult{Algorithms: []string{}}
	var items []*Component
	switch p.ProtoType {
	case "ike":
		refs := p.IKEAuth
		if len(refs) == 0 && len(p.IKEKE) == 0 {
			refs = p.Refs // IKEv1 or unknown version: one cryptoRefArray
		}
		for _, ref := range refs {
			c := r.c.Get(ref)
			if c == nil {
				continue
			}
			if c.Primitive == "signature" || c.Primitive == "pke" || c.MaterialType == "secret-key" || len(p.IKEAuth) > 0 {
				items = append(items, c)
			}
		}
	case "tls":
		for _, ref := range p.DependsOn {
			cert := r.c.Get(ref)
			if cert == nil || cert.AssetType != "certificate" {
				continue
			}
			a.Certificates = append(a.Certificates, cert.Name)
			key := r.c.Get(cert.CertKey)
			var alg *Component
			if key != nil {
				alg = r.c.Get(key.MaterialAlg)
			}
			if alg == nil {
				a.Verdict, a.Reason = "unknown", fmt.Sprintf("the key of %s is not recorded", clip(cert.Name, 80))
				return a
			}
			items = append(items, alg)
		}
	case "ssh":
		for _, ref := range p.Refs {
			if c := r.c.Get(ref); c != nil && c.Primitive == "signature" {
				items = append(items, c)
			}
		}
	}
	if len(items) == 0 {
		a.Verdict, a.Reason = "unknown", "no authentication is recorded, for example a certificate that is not in the backup"
		return a
	}
	var classical, psk, pq bool
	for _, c := range items {
		a.Algorithms = append(a.Algorithms, c.Name)
		switch {
		case c.MaterialType == "secret-key":
			psk = true
		case c.AssetType != "algorithm":
			a.Verdict, a.Reason = "unknown", fmt.Sprintf("%s is not a recognised authentication method", clip(c.Name, 80))
			return a
		default:
			if s, ok := r.d.Signature(c.OID, c.Name); ok {
				pq = true
				if a.NISTCategory == 0 || s.Category < a.NISTCategory {
					a.NISTCategory = s.Category
				}
			} else if (c.Primitive == "signature" || c.Primitive == "pke") && c.QuantumLvl != nil && *c.QuantumLvl == 0 {
				classical = true
			} else {
				a.Verdict, a.Reason, a.NISTCategory = "unknown", fmt.Sprintf("%s is not a recognised authentication algorithm", clip(c.Name, 80)), 0
				return a
			}
		}
	}
	switch {
	case classical:
		a.Verdict, a.NISTCategory = "classical", 0
	case psk:
		a.Verdict, a.NISTCategory = "psk", 0
	case pq:
		a.Verdict = "pq"
	}
	return a
}

// lines returns a protocol's configuration lines, or, when none is
// configured, the defaults table its values come from.
func lines(p *Component) (*LineRange, string) {
	var lr *LineRange
	for _, o := range p.Occurrences {
		if o.Line <= 0 {
			continue
		}
		if lr == nil {
			lr = &LineRange{First: o.Line, Last: o.Line}
		}
		lr.First, lr.Last = min(lr.First, o.Line), max(lr.Last, o.Line)
	}
	if lr != nil {
		return lr, ""
	}
	return nil, p.Properties["cbom-netscan:fortios:defaults-table"]
}
