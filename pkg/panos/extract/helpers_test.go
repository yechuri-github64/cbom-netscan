// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract_test

import (
	"encoding/xml"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/extract"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// The configurations in these tests are written by hand and dedicated to the
// public domain (CC0-1.0). They hold no data of a real device.

const prefix = "cbom-netscan:panos:"

// secret is the base64 of "synthetic-secret", which no output may contain, and
// encrypted is how PAN-OS would store one.
const (
	secret    = "c3ludGhldGljLXNlY3JldA=="
	encrypted = "-AQ==" + secret
)

// now is the time that certificates are checked against.
var now = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// element is one element of a configuration that a test builds.
type element struct {
	name, entry, text string
	children          []*element
}

func (e *element) child(name, entry string) *element {
	for _, c := range e.children {
		if c.name == name && c.entry == entry {
			return c
		}
	}
	c := &element{name: name, entry: entry}
	e.children = append(e.children, c)
	return c
}

func (e *element) write(b *strings.Builder) {
	escape := func(s string) string {
		var out strings.Builder
		if err := xml.EscapeText(&out, []byte(s)); err != nil {
			panic(err)
		}
		return strings.ReplaceAll(out.String(), "&#xA;", "\n")
	}
	b.WriteString("<" + e.name)
	if e.entry != "" {
		b.WriteString(` name="` + escape(e.entry) + `"`)
	}
	b.WriteString(">" + escape(e.text))
	if len(e.children) > 0 {
		b.WriteString("\n")
		for _, c := range e.children {
			c.write(b)
		}
	}
	b.WriteString("</" + e.name + ">\n")
}

// firewall is a configuration file of a PAN-OS release ("" for a file that does
// not name one) with these settings, one on each line. A line has the path of
// an element, as evidence shows it, and its text:
//
//	network ike gateway/gw/protocol version = ikev2
//	network ike crypto-profiles ike-crypto-profiles/p/hash = [ sha256 sha384 ]
//
// Brackets hold the members of a list.
func firewall(release string, settings ...string) string {
	root := &element{name: "config"}
	device := root.child("devices", "").child("entry", "localhost.localdomain")
	for line := range strings.Lines(strings.Join(settings, "\n")) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		path, text, _ := strings.Cut(line, " = ")
		e := device
		if strings.HasPrefix(path, "shared ") {
			e = root
		}
		for i, part := range strings.Split(path, "/") {
			if i%2 == 1 {
				e = e.child("entry", part)
				continue
			}
			for name := range strings.FieldsSeq(part) {
				e = e.child(name, "")
			}
		}
		if list, ok := strings.CutPrefix(text, "[ "); ok {
			for m := range strings.FieldsSeq(strings.TrimSuffix(list, "]")) {
				e.children = append(e.children, &element{name: "member", text: m})
			}
			continue
		}
		e.text = strings.ReplaceAll(text, `\n`, "\n")
	}
	var b strings.Builder
	root.write(&b)
	attributes := ""
	if release != "" {
		family := regexp.MustCompile(`^\d+\.\d+`).FindString(release)
		attributes = ` version="` + family + `.0" urldb="paloaltonetworks"`
		if release != family {
			attributes += ` detail-version="` + release + `"`
		}
	}
	return `<?xml version="1.0"?>` + "\n" + strings.Replace(b.String(), "<config", "<config"+attributes, 1)
}

// result is what the extractor makes of a configuration.
type result struct {
	*testing.T
	inv  *model.Inventory
	meta map[string]string
}

func run(t *testing.T, config string) *result {
	t.Helper()
	cfg, err := tree.Parse(strings.NewReader(config), "fw.xml")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	for _, w := range cfg.Warnings {
		t.Errorf("the reader warns: %s: %s", w.Code, w.Message)
	}
	inv := model.NewInventory()
	return &result{t, inv, extract.Extract(cfg, "fw.xml", now, inv)}
}

// asset returns the component of this name, which must exist once.
func (r *result) asset(name string) *model.Asset {
	r.Helper()
	var found []*model.Asset
	for _, a := range r.inv.Assets {
		if a.Name == name {
			found = append(found, a)
		}
	}
	if len(found) != 1 {
		r.Fatalf("%d components are named %q, want 1", len(found), name)
	}
	return found[0]
}

func (r *result) has(name string) bool {
	return slices.ContainsFunc(r.inv.Assets, func(a *model.Asset) bool { return a.Name == name })
}

// names are the names of the components with these bom-refs.
func (r *result) names(refs ...string) string {
	r.Helper()
	var out []string
	for _, ref := range refs {
		i := slices.IndexFunc(r.inv.Assets, func(a *model.Asset) bool { return a.ID == ref })
		if i < 0 {
			r.Errorf("no component has the bom-ref %q", ref)
			continue
		}
		out = append(out, r.inv.Assets[i].Name)
	}
	return strings.Join(out, ", ")
}

// protocols describes every protocol component whose name starts with one of
// the prefixes: its algorithms and everything that the report needs, but not
// the properties of its settings.
func (r *result) protocols(starts ...string) string {
	r.Helper()
	var b strings.Builder
	for _, a := range r.inv.Assets {
		if a.Type != model.AssetTypeProtocol || !slices.ContainsFunc(starts, func(s string) bool { return strings.HasPrefix(a.Name, s) }) {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\n", a.Name, strings.TrimSpace(a.Proto.Type+" "+a.Proto.Version))
		show := func(what, text string) {
			if text != "" {
				fmt.Fprintf(&b, "  %s: %s\n", what, text)
			}
		}
		p := a.Proto
		show("encr", r.names(p.IKEEncr...))
		show("integ", r.names(p.IKEInteg...))
		show("prf", r.names(p.IKEPRF...))
		show("ke", r.names(p.IKEKE...))
		show("auth", r.names(p.IKEAuth...))
		show("refs", r.names(p.Refs...))
		show("options", a.Properties[model.PropKexOptions])
		for n := 1; n <= 7; n++ {
			show(fmt.Sprintf("round %d", n), a.Properties[model.PropKexAdditional(n)])
		}
		show("ppk", a.Properties[model.PropKexPPK])
		peer := a.Properties[model.PropAuthRemote]
		if refs := a.Properties[model.PropAuthRemoteRefs]; refs != "" {
			peer += " (" + r.names(strings.Fields(refs)...) + ")"
		}
		show("peer", peer)
		show("phase 1", a.Properties[model.PropIPsecPhase1])
		show("depends on", r.names(a.DependsOn...))
	}
	return b.String()
}

// props checks properties of a component, by their names without the prefix. A
// property that is "" must not be there.
func (r *result) props(asset string, want map[string]string) {
	r.Helper()
	a := r.asset(asset)
	for _, name := range slices.Sorted(maps.Keys(want)) {
		got, ok := a.Properties[prefix+name]
		if got != want[name] || ok != (want[name] != "") {
			r.Errorf("%s: %s = %q, want %q", asset, name, got, want[name])
		}
	}
}

// warnings checks the codes of the warnings, in order.
func (r *result) warnings(want ...string) {
	r.Helper()
	var got []string
	for _, w := range r.inv.Warnings {
		got = append(got, w.Code)
	}
	if !slices.Equal(got, want) {
		r.Errorf("warnings = %v, want %v", got, want)
		for _, w := range r.inv.Warnings {
			r.Logf("%s: %s", w.Code, w.Message)
		}
	}
}

// same compares two texts of several lines, without their indentation.
func same(t *testing.T, got, want string) {
	t.Helper()
	trim := func(s string) string {
		var out []string
		for line := range strings.Lines(s) {
			if line = strings.TrimSpace(line); line != "" {
				out = append(out, line)
			}
		}
		return strings.Join(out, "\n")
	}
	if got, want := trim(got), trim(want); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// certificate is the PEM text of a test certificate, as a setting's text.
func certificate(t testing.TB, name string) string {
	t.Helper()
	data, err := os.ReadFile("../../fortios/extract/certs/testdata/" + name + ".pem")
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(strings.TrimSpace(string(data)), "\n", `\n`)
}
