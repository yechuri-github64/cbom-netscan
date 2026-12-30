// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"slices"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// usage says which algorithms a protocol or certificate uses by itself, for
// the rules that match by use. A CBOM lists the X25519 inside X25519MLKEM768
// as an algorithm too, so that an algorithm is in the CBOM does not say that
// anything rests on it alone.
type usage struct {
	run *pqcRun
	of  map[*Component][]*Component
}

func newUsage(c *CBOM) *usage {
	return &usage{run: &pqcRun{c: c, own: ownCBOM(c)}, of: map[*Component][]*Component{}}
}

// matching lists the algorithms comp uses by itself that rule matches.
func (u *usage) matching(rule *rules.Rule, comp *Component) []*Component {
	algs, ok := u.of[comp]
	if !ok {
		algs = u.algorithms(comp)
		u.of[comp] = algs
	}
	var out []*Component
	for _, alg := range algs {
		if rule.MatchesUse(alg.subject()) {
			out = append(out, alg)
		}
	}
	return out
}

// algorithms lists what comp uses by itself, each algorithm once: a
// certificate its key, a protocol its key exchange options and, for SSH, its
// host-key algorithms. A protocol's certificates are components of their own.
func (u *usage) algorithms(comp *Component) []*Component {
	switch comp.AssetType {
	case "certificate":
		if key := u.certificateKey(comp); key != nil {
			return []*Component{key}
		}
	case "protocol":
		if !u.run.touchesDuplicate(comp) {
			return append(u.keyExchange(comp), u.hostKeys(comp)...)
		}
	}
	return nil
}

// certificateKey is the algorithm of a certificate's key, or nil when the
// CBOM does not record it or a bom-ref on the way is ambiguous.
func (u *usage) certificateKey(cert *Component) *Component {
	c := u.run.c
	key := c.Get(cert.CertKey)
	if key == nil || c.Duplicated(cert.CertKey) || c.Duplicated(key.MaterialAlg) {
		return nil
	}
	if alg := c.Get(key.MaterialAlg); alg != nil && alg.AssetType == "algorithm" {
		return alg
	}
	return nil
}

// keyExchange lists the options of a protocol's key exchange that are a
// classical algorithm by themselves. A combined one, such as X25519MLKEM768,
// is not among them, and neither are the additional rounds of RFC 9370: an
// IPsec tunnel's Diffie-Hellman group counts with or without them.
//
// Where the CBOM does not record the options, they are read from the
// references as the pqc rule set does: only from another tool's CBOM in which
// every reference that may be a key exchange is a classical one. A list that
// is too long for the pqc rule set is not read here either.
func (u *usage) keyExchange(p *Component) []*Component {
	direct := u.run.directAlgorithms(p)
	options, recorded := p.Properties[model.PropKexOptions]
	if !recorded {
		if u.run.own || slices.ContainsFunc(direct, func(a *Component) bool {
			return slices.Contains([]string{"kem", "combiner", "", "other", "unknown"}, a.Primitive)
		}) {
			return nil
		}
		return slices.DeleteFunc(direct, func(a *Component) bool { return a.Primitive != "key-agree" })
	}
	names := strings.Fields(options)
	if len(names) > maxNames {
		return nil
	}
	byName := map[string][]*Component{}
	for _, a := range direct {
		byName[a.Name] = append(byName[a.Name], a)
	}
	var out []*Component
	for _, name := range names {
		if found := byName[name]; len(found) == 1 && found[0].Primitive == "key-agree" {
			out = append(out, found[0])
		}
		delete(byName, name) // an option listed twice counts once
	}
	return out
}

// hostKeys lists the algorithms with which an SSH server proves who it is, as
// sshAuth finds them.
func (u *usage) hostKeys(p *Component) []*Component {
	if p.ProtoType != "ssh" {
		return nil
	}
	return slices.DeleteFunc(u.run.directAlgorithms(p), func(a *Component) bool { return a.Primitive != "signature" && a.Primitive != "pke" })
}

// maxPlaced bounds, for one component, the algorithms whose places describe
// looks up. No service has so many short keys, but a CBOM can be made to give
// hundreds of tunnels hundreds of groups, each with hundreds of places.
const maxPlaced = 32

// describe adds to a finding on comp the algorithms the rule matched, and
// narrows its location to where comp sets them: the dhgrp line of a tunnel,
// not all of its lines. A certificate is one place anyway, and with more than
// maxPlaced algorithms all of comp's places stay.
func (f *Finding) describe(comp *Component, algs []*Component) {
	for _, a := range algs {
		f.Algorithms = append(f.Algorithms, clip(a.Name, 80))
	}
	if comp.AssetType == "certificate" || len(algs) > maxPlaced {
		return
	}
	at, all := places(comp, algs)
	if all {
		f.Defaults = "" // the defaults are of other values
	}
	// Without a common place and without defaults, as in a CBOM that gives
	// evidence for protocols only, all of comp's places stay.
	if len(at) > 0 || f.Defaults != "" {
		f.Occurrences = at
	}
}

// narrow keeps the places where a finding's component has one of settings: the
// ike-version line of a tunnel, not all of its lines. A component with
// defaults and no such line has the setting from them.
func (f *Finding) narrow(settings []string) {
	at := []Occurrence{}
	for _, o := range f.Occurrences {
		if slices.Contains(settings, o.Symbol[strings.LastIndex(o.Symbol, "/")+1:]) {
			at = append(at, o)
		}
	}
	if len(at) > 0 {
		f.Defaults = "" // the defaults are of other values
	}
	if len(at) > 0 || f.Defaults != "" {
		f.Occurrences = at
	}
}

// places are the occurrences of comp that an algorithm of algs has too: where
// comp sets it. all is false when an algorithm has none in common with comp,
// as one from the firmware's defaults.
//
// Occurrences are sorted. The shorter list is looked up in the longer one, so
// a CBOM with many of both stays quick to assess.
func places(comp *Component, algs []*Component) (at []Occurrence, all bool) {
	hit := make([]bool, len(comp.Occurrences))
	all = true
	for _, a := range algs {
		found := false
		if len(a.Occurrences) < len(comp.Occurrences) {
			for _, o := range a.Occurrences {
				if i, ok := slices.BinarySearchFunc(comp.Occurrences, o, compareOccurrence); ok {
					hit[i], found = true, true
				}
			}
		} else {
			for i, o := range comp.Occurrences {
				if _, ok := slices.BinarySearchFunc(a.Occurrences, o, compareOccurrence); ok {
					hit[i], found = true, true
				}
			}
		}
		all = all && found
	}
	at = []Occurrence{}
	for i, o := range comp.Occurrences {
		if hit[i] {
			at = append(at, o)
		}
	}
	return at, all
}
