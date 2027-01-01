// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package certs extracts certificates from "config vpn certificate local",
// "ca", and "remote" (and the same tables under "config certificate", which
// 7.6.7 and 8.0.1 also have), per research notes §3.8. Package certinfo reads
// the certificates and says what is recorded for each. Local certificates also
// record enroll-protocol when it is set (none, scep, cmpv2, acme2, est).
//
// The private-key value is never parsed, decoded, or emitted: the code only
// checks whether the field is set and, to tell its form, its first token or
// a PEM key's BEGIN line (plus, for traditional RSA/EC/DSA keys, the RFC 1421
// Proc-Type header). An unencrypted PEM key is warned about. The password
// field is never read.
//
// In a multi-VDOM backup each VDOM's tables also list the global (factory)
// certificates by name, with range global and no PEM. Such an entry is a
// reference to the global certificate of the same name: it adds no component
// of its own, and the global certificate gets an evidence occurrence and a
// referenced-from property for each VDOM that lists it.
//
// An Index lets other extractors (IPsec, SSL VPN, admin HTTPS) reference a
// certificate by name. It computes the same bom-refs Extract uses, so
// extractor order does not matter.
package certs

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/internal/field"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/tree"
	"github.com/yechuri-github64/cbom-netscan/pkg/internal/certinfo"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// table is one certificate table and the field holding its PEM.
type table struct {
	path     string // config path
	pemField string
	kind     string // local | ca | remote
}

// tables lists the certificate tables (research notes §3.8). The
// "certificate ..." paths hold the same fields as "vpn certificate ...".
var tables = []table{
	{"vpn certificate local", "certificate", "local"},
	{"vpn certificate ca", "ca", "ca"},
	{"vpn certificate remote", "remote", "remote"},
	{"certificate local", "certificate", "local"},
	{"certificate ca", "ca", "ca"},
	{"certificate remote", "remote", "remote"},
}

// Values recorded as properties when configured; anything else is ignored.
var (
	knownSource = map[string]bool{"factory": true, "user": true, "bundle": true}
	knownRange  = map[string]bool{"global": true, "vdom": true}
	knownEnroll = map[string]bool{"none": true, "scep": true, "cmpv2": true, "acme2": true, "est": true}
)

// Extract adds certificate components for every certificate in every scope
// of t. now is the reference time for the expiry check; if it is zero, expiry
// is recorded as not evaluated.
func Extract(t *tree.Tree, location string, inv *model.Inventory, now time.Time) {
	// First pass: VDOM entries that point at a global certificate. Their
	// occurrences go on the global component, keyed by table kind and name.
	ix := NewIndex(t)
	refs := map[string][]model.Evidence{}
	for _, scope := range t.Scopes() {
		for _, tb := range tables {
			for _, e := range t.Get(scope, tb.path) {
				if !globalRef(scope, tb, e) {
					continue
				}
				ev := model.Evidence{Location: location, Line: e.Attr("range").Line, Symbol: tb.path + "/" + e.Name + "/range", Context: scope.Context()}
				if !ix.global(tb.kind, e.Name) {
					inv.AddWarning(model.Warning{
						Code:    "cert-reference-missing",
						Message: fmt.Sprintf("vpn certificate %s %q in %s has range global, but the backup has no global certificate of that name", tb.kind, e.Name, ev.Context),
						Ev:      ev,
					})
					continue
				}
				k := tb.kind + "\x00" + e.Name
				refs[k] = append(refs[k], ev)
			}
		}
	}
	for _, scope := range t.Scopes() {
		for _, tb := range tables {
			for _, e := range t.Get(scope, tb.path) {
				if globalRef(scope, tb, e) {
					continue
				}
				var from []model.Evidence
				if scope.Kind == tree.KindGlobal {
					from = refs[tb.kind+"\x00"+e.Name]
				}
				certinfo.Add(inv, newEntry(location, scope, tb, e, from), now)
			}
		}
	}
}

// globalRef reports whether e, in a VDOM, only refers to the global
// certificate of the same name: range global and no PEM.
func globalRef(scope tree.Scope, tb table, e *tree.Entry) bool {
	if scope.Kind != tree.KindVDOM {
		return false
	}
	if a := e.Attr(tb.pemField); a != nil && !a.Unset && len(a.Values) > 0 {
		return false
	}
	r := e.Attr("range")
	return r != nil && !r.Unset && len(r.Values) == 1 && r.Values[0] == "global"
}

// Refs are the bom-refs another component needs to point at a certificate.
type Refs struct {
	Cert    string // certificate component
	KeyAlg  string // the certificate key's algorithm component; empty if the PEM does not parse
	Missing bool   // no local certificate with that name in the backup
	// Reported is set with Missing when the name is a VDOM reference to a
	// global certificate that is not in the backup. Extract already warns
	// about that (cert-reference-missing), so callers should not warn again.
	Reported bool
	// Ambiguous is set when the table where the name was found has more than
	// one edit block with that name and they carry different certificates.
	// The refs are the first copy's, but FortiOS applies a later edit on top,
	// so callers warn (cert-reference-ambiguous). Identical copies merge into
	// one component, so they are not ambiguous.
	Ambiguous bool
}

// Index finds the certificates of a backup by name. It reads a certificate
// when its name is first looked up, and only then: in a large or crafted
// backup, thousands of tunnels can each name hundreds of certificates.
type Index struct {
	named map[place]*copies
}

// place is a name in one certificate table of one scope.
type place struct {
	scope      tree.Scope
	path, name string
}

// copies are the edit blocks of one place, in file order, and what was read
// from them.
type copies struct {
	entries []*tree.Entry
	read    bool
	refs    Refs // Missing when every one only refers to a global certificate
}

// NewIndex indexes the certificate tables of every scope of t.
func NewIndex(t *tree.Tree) *Index {
	ix := &Index{named: map[place]*copies{}}
	for _, scope := range t.Scopes() {
		for _, tb := range tables {
			for _, e := range t.Get(scope, tb.path) {
				at := place{scope, tb.path, e.Name}
				if ix.named[at] == nil {
					ix.named[at] = &copies{}
				}
				ix.named[at].entries = append(ix.named[at].entries, e)
			}
		}
	}
	return ix
}

// global reports whether the global scope has a certificate entry of the
// given kind and name.
func (ix *Index) global(kind, name string) bool {
	return slices.ContainsFunc(tables, func(tb table) bool {
		return tb.kind == kind && ix.named[place{tree.ScopeGlobal, tb.path, name}] != nil
	})
}

// Ref finds the local certificate name for a component in scope, looking in
// scope first and then in the global scope (multi-VDOM backups keep shared
// certificates there). A VDOM entry that only refers to the global
// certificate (range global, no PEM) resolves to the global one. It returns
// the bom-refs Extract gives that certificate, without adding anything to an
// inventory.
func (ix *Index) Ref(scope tree.Scope, name string) Refs { return ix.find(scope, name, "local") }

// CARef is Ref for a CA certificate (vpn certificate ca), such as the CA a
// user peer's certificate must chain to.
func (ix *Index) CARef(scope tree.Scope, name string) Refs { return ix.find(scope, name, "ca") }

func (ix *Index) find(scope tree.Scope, name, kind string) Refs {
	missing := Refs{Missing: true}
	for {
		for _, tb := range tables {
			c := ix.named[place{scope, tb.path, name}]
			if tb.kind != kind || c == nil {
				continue
			}
			if !c.read {
				c.refs, c.read = readRefs(c.entries, scope, tb), true
			}
			if !c.refs.Missing {
				return c.refs
			}
			missing.Reported = true // a VDOM entry names a global certificate
		}
		if scope.Kind != tree.KindVDOM {
			return missing
		}
		scope = tree.ScopeGlobal
	}
}

// readRefs gives the refs of the first of es, the entries of one name in a
// table, that is a certificate of its own.
func readRefs(es []*tree.Entry, scope tree.Scope, tb table) Refs {
	for _, e := range es {
		if globalRef(scope, tb, e) {
			continue
		}
		r := Refs{
			Cert:      model.BOMRef(model.AssetTypeCertificate, certName(scope, tb, e)),
			Ambiguous: different(es, tb),
		}
		if p, err := certinfo.Parse(pemText(e.Attr(tb.pemField))); err == nil {
			r.KeyAlg = model.BOMRef(model.AssetTypeAlgorithm, p.KeyAlgorithm())
		}
		return r
	}
	return Refs{Missing: true}
}

// different reports whether es do not all carry the same certificate (see
// certValue).
func different(es []*tree.Entry, tb table) bool {
	if len(es) < 2 {
		return false
	}
	first := certValue(es[0], tb)
	return slices.ContainsFunc(es[1:], func(e *tree.Entry) bool { return certValue(e, tb) != first })
}

// certValue identifies the certificate an entry carries: its DER when the PEM
// parses, so line wrapping does not matter; otherwise the field's text, or ""
// when there is none (a VDOM reference to a global certificate).
func certValue(e *tree.Entry, tb table) string {
	a := e.Attr(tb.pemField)
	if p, err := certinfo.Parse(pemText(a)); err == nil {
		return "der:" + string(p.Raw())
	}
	if a == nil || a.Unset {
		return ""
	}
	return "text:" + strings.Join(a.Values, "\n")
}

// certName is the component name: table kind, entry name, and scope.
func certName(scope tree.Scope, tb table, e *tree.Entry) string {
	return "FortiOS certificate " + tb.kind + " " + e.Name + scope.Suffix()
}

// pemText is the certificate field's value, or "" if it is not set.
func pemText(attr *tree.Attr) string {
	if attr == nil || attr.Unset || len(attr.Values) == 0 {
		return ""
	}
	return strings.Join(attr.Values, " ")
}

// newEntry describes one certificate entry. from holds the occurrences of VDOM
// entries that refer to this (global) certificate.
func newEntry(location string, scope tree.Scope, tb table, e *tree.Entry, from []model.Evidence) certinfo.Entry {
	at := func(line int, name string) model.Evidence {
		return model.Evidence{Location: location, Line: line, Symbol: tb.path + "/" + e.Name + name, Context: scope.Context()}
	}
	pem := e.Attr(tb.pemField)
	out := certinfo.Entry{
		Name:       certName(scope, tb, e),
		PEM:        pemText(pem),
		At:         at(e.Line, ""),
		Field:      at(0, "/"+tb.pemField),
		Also:       from,
		Properties: settings(tb, e),
		Key:        privateKey(tb, e, at),
	}
	if pem != nil {
		out.Field.Line = pem.Line
	}
	if len(from) > 0 {
		var ctx []string
		for _, f := range from {
			ctx = append(ctx, f.Context)
		}
		slices.Sort(ctx)
		out.Properties[field.Prefix+"referenced-from"] = strings.Join(slices.Compact(ctx), ", ")
	}
	return out
}

// settings are the entry's table kind and its known enroll-protocol (local
// certificates only), source and range values.
func settings(tb table, e *tree.Entry) map[string]string {
	props := map[string]string{field.Prefix + "certificate-kind": tb.kind}
	for _, f := range []struct {
		key   string
		known map[string]bool
	}{{"enroll-protocol", knownEnroll}, {"source", knownSource}, {"range", knownRange}} {
		if f.key == "enroll-protocol" && tb.kind != "local" {
			continue
		}
		if a := e.Attr(f.key); a != nil && !a.Unset && len(a.Values) == 1 && f.known[a.Values[0]] {
			props[field.Prefix+f.key+":value"] = a.Values[0]
			props[field.Prefix+f.key+":line"] = strconv.Itoa(a.Line)
		}
	}
	return props
}

// privateKey describes a local certificate's private key, or returns nil when
// none is set. Of the value, only the first token or a PEM key's header is
// looked at, to tell its form (private-key:form).
func privateKey(tb table, e *tree.Entry, at func(line int, name string) model.Evidence) *certinfo.PrivateKey {
	a := e.Attr("private-key")
	if tb.kind != "local" || a == nil || a.Unset || len(a.Values) == 0 {
		return nil
	}
	var form string
	switch a.Values[0] {
	case "ENC":
		form = "ENC" // encrypted by FortiOS
	case "FortinetPasswordMask":
		form = "masked"
	default:
		form = certinfo.PEMKeyForm(a.Values[0])
	}
	return &certinfo.PrivateKey{
		At: at(a.Line, "/private-key"),
		Properties: map[string]string{
			field.Prefix + "private-key":      "present",
			field.Prefix + "private-key:form": form,
		},
		Exposed: certinfo.Exposed(form),
	}
}
