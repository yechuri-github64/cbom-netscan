// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package extract turns a PAN-OS configuration into components of the crypto
// inventory:
//
//	PAN-OS IKE gateway NAME       IKE; a second one, (IKEv1 fallback), when the gateway may use both versions
//	PAN-OS IPsec tunnel NAME      ESP or AH, depending on the tunnel's gateways
//	PAN-OS admin HTTPS TLS 1.2    TLS, one for each version, of the web interface, of each GlobalProtect
//	                              portal and gateway, and of the Authentication Portal
//	PAN-OS admin SSH              the SSH server of the command line
//	PAN-OS certificate NAME       certificates with their keys (package certinfo)
//
// They show what is configured, not what peers negotiate. The names of
// elements, their options and their defaults are documented by Palo Alto
// Networks; docs/panos-parser-research.md cites the pages.
//
// The algorithms of a gateway or a service are in a profile that it names. A
// component records the settings of its profiles like its own, and the
// evidence context names the profile that a line belongs to. A profile that
// nothing uses is left out: every firewall has built-in ones with weak
// algorithms, such as "default".
//
// A gateway or tunnel that is disabled is not part of the inventory. It is
// listed in the metadata, with a warning.
package extract

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/internal/algo"
	"github.com/yechuri-github64/cbom-netscan/pkg/internal/certinfo"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// Extract adds the cryptography of cfg to inv. It returns the metadata
// properties of the CBOM: the release, and which parts of the configuration
// the inventory covers. location is the file's name, for evidence. now is the
// reference time for expired certificates; if it is zero, expiry is recorded
// as not evaluated.
func Extract(cfg *tree.Config, location string, now time.Time, inv *model.Inventory) map[string]string {
	x := &extractor{
		cfg: cfg, loc: location, inv: inv, release: releaseOf(cfg), vsys: cfg.Vsys(),
		tables:        map[string]*table{},
		gateways:      map[string]gateway{},
		certs:         map[*tree.Node]certinfo.Refs{},
		ikeProfiles:   map[string]*ikeProfile{},
		ipsecProfiles: map[string]*ipsecProfile{},
		tlsProfiles:   map[*tree.Node]*tlsProfile{},
		peerIssuers:   map[*tree.Node]issuers{},
	}
	x.findManager()
	x.certificates(now)
	for _, n := range cfg.Device("network/ike/gateway/*") {
		x.gateway(n)
	}
	for _, n := range cfg.Device("network/tunnel/ipsec/*") {
		x.tunnel(n)
	}
	x.tls()
	x.ssh()
	return x.metadata()
}

type extractor struct {
	cfg     *tree.Config
	loc     string
	inv     *model.Inventory
	release release
	vsys    []*tree.Node      // the virtual systems
	tables  map[string]*table // those that something was looked up in, by path
	manager string            // what manages the firewall from outside, or ""
	managed model.Evidence    // the setting that says so

	certs    map[*tree.Node]certinfo.Refs // by certificate entry
	gateways map[string]gateway           // by name

	// Profiles that something uses. Each is read once, so that a warning
	// about it is given once.
	ikeProfiles   map[string]*ikeProfile
	ipsecProfiles map[string]*ipsecProfile
	tlsProfiles   map[*tree.Node]*tlsProfile
	peerIssuers   map[*tree.Node]issuers // of certificate profiles

	disabled []string // what is left out because it is switched off
}

// full reports whether the inventory has reached a limit. No CBOM is written
// then, so what is still to come is not looked at.
func (x *extractor) full() bool { return x.inv.Exceeded() != nil }

func (x *extractor) warn(code, message string, at model.Evidence) {
	x.inv.AddWarning(model.Warning{Code: code, Message: message, Ev: at})
}

// at is the evidence for an element. profile names the profile it belongs to,
// or is empty for a component's own setting.
func (x *extractor) at(n *tree.Node, profile string) model.Evidence {
	return model.Evidence{Location: x.loc, Line: n.Line, Symbol: n.Path, Context: profile}
}

// protocol is a new protocol component. line is where its entry starts, or 0.
func (x *extractor) protocol(name, kind, version string, line int) *model.Asset {
	return &model.Asset{
		Type:       model.AssetTypeProtocol,
		Name:       name,
		Line:       line,
		Proto:      &model.Protocol{Type: kind, Version: version},
		Properties: map[string]string{prefix + "view": "configured"},
	}
}

// algorithm adds the component of a named algorithm for the value it, and
// returns its bom-ref, followed by those of the algorithms that it combines.
// Everything that uses an algorithm refers to one component, whose evidence
// lists all the places. A default adds no place.
func (x *extractor) algorithm(name string, it item) []string {
	refs := []string{""}
	for _, part := range algo.Parts(name) {
		refs = append(refs, x.algorithm(part, it)...)
	}
	a := algo.Component(name)
	a.DependsOn = slices.Clone(refs[1:])
	refs[0] = x.addAlgorithm(a, it)
	return refs
}

func (x *extractor) addAlgorithm(a *model.Asset, it item) string {
	if it.at.Line > 0 {
		a.Evidence = []model.Evidence{it.at}
	}
	return x.inv.Add(a).ID
}

// refs collects the algorithm references of one protocol component, in order
// and without duplicates.
type refs struct {
	encr, integ, prf, ke, auth []string
}

func add(slot *[]string, ids ...string) {
	for _, id := range ids {
		if !slices.Contains(*slot, id) {
			*slot = append(*slot, id)
		}
	}
}

// unique returns ids in order, each once.
func unique(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	var out []string
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// apply writes the references to p: into the slots of the IKEv2 transform
// types when ikev2 is set, otherwise into one list.
func (r *refs) apply(p *model.Protocol, ikev2 bool) {
	if ikev2 {
		p.IKEEncr, p.IKEInteg, p.IKEPRF, p.IKEKE, p.IKEAuth = r.encr, r.integ, r.prf, r.ke, r.auth
		return
	}
	for _, slot := range [][]string{r.encr, r.integ, r.prf, r.ke, r.auth} {
		add(&p.Refs, slot...)
	}
}

// release is the PAN-OS release of the file, such as 11.2.7. When the file names
// only the release family, 11.2, exact is false. When it names none, known is
// false as well, and neither before nor from holds.
type release struct {
	major, minor, patch int
	known, exact        bool
}

func releaseOf(cfg *tree.Config) release {
	text, _, _ := strings.Cut(cfg.Firmware(), "-") // without a hotfix, such as -h2
	var n [3]int
	parts := strings.Split(text, ".")
	for i, part := range parts {
		var err error
		if n[i], err = strconv.Atoi(part); err != nil {
			return release{}
		}
	}
	return release{n[0], n[1], n[2], true, len(parts) == 3}
}

func (r release) before(major, minor int) bool {
	return r.known && (r.major < major || r.major == major && r.minor < minor)
}

func (r release) from(major, minor int) bool { return r.known && !r.before(major, minor) }

// since is the first release that has something.
type since struct{ major, minor, patch int }

func (s since) String() string {
	if s.patch == 0 {
		return fmt.Sprintf("%d.%d", s.major, s.minor)
	}
	return fmt.Sprintf("%d.%d.%d", s.major, s.minor, s.patch)
}

// has says whether the release is s or a later one: yes, no, or unknown when the
// file does not name it exactly enough.
func (r release) has(s since) string {
	switch {
	case !r.known:
		return unknown
	case r.before(s.major, s.minor):
		return no
	case r.major != s.major || r.minor != s.minor || s.patch == 0:
		return yes
	case !r.exact:
		return unknown
	case r.patch < s.patch:
		return no
	}
	return yes
}

// table has the entries of a table by name. When the file has several of one
// name, it is the last one, as for a repeated setting; the reader has warned.
type table struct {
	shared map[string]*tree.Node
	vsys   map[*tree.Node]map[string]*tree.Node // by virtual system
	owners map[string][]*tree.Node              // the virtual systems that have the name
}

func byName(entries []*tree.Node) map[string]*tree.Node {
	m := make(map[string]*tree.Node, len(entries))
	for _, e := range entries {
		m[e.Entry] = e
	}
	return m
}

// find returns the entry of a table that a setting names, and the virtual
// system it belongs to, which is nil for a shared one. A setting of a virtual
// system can name one of its own or a shared one. Any other setting names a
// shared one; if there is none, the one of a virtual system is taken. When
// several virtual systems have the name, which one it means is not known, and
// find returns only that.
func (x *extractor) find(path, name string, vsys *tree.Node) (n, owner *tree.Node, several bool) {
	t := x.tables[path]
	if t == nil {
		t = &table{shared: byName(x.cfg.Find("shared/" + path + "/*")),
			vsys: map[*tree.Node]map[string]*tree.Node{}, owners: map[string][]*tree.Node{}}
		for _, v := range x.vsys {
			t.vsys[v] = byName(v.Entries(path))
			for name := range t.vsys[v] {
				t.owners[name] = append(t.owners[name], v)
			}
		}
		x.tables[path] = t
	}
	if vsys != nil {
		if n := t.vsys[vsys][name]; n != nil {
			return n, vsys, false
		}
	}
	if n := t.shared[name]; n != nil || vsys != nil {
		return n, nil, false
	}
	switch owners := t.owners[name]; len(owners) {
	case 0:
		return nil, nil, false
	case 1:
		return t.vsys[owners[0]][name], owners[0], false
	}
	return nil, nil, true
}

// warnSeveral warns that a setting names something that is not shared and that
// several virtual systems have.
func (x *extractor) warnSeveral(user, kind string, name value) {
	x.warn("ambiguous-name", fmt.Sprintf("%s uses the %s %q, which is not a shared one, and several virtual systems have one of this name; which of them applies is not known", user, kind, name.text()), name.at)
}

// profile returns the entry of a table of the firewall that a setting names, or
// nil.
func (x *extractor) profile(path, name string) *tree.Node {
	t := x.tables[path]
	if t == nil {
		t = &table{shared: byName(x.cfg.Device(path + "/*"))}
		x.tables[path] = t
	}
	return t.shared[name]
}
