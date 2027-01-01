// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"fmt"

	"github.com/yechuri-github64/cbom-netscan/pkg/internal/algo"
	"github.com/yechuri-github64/cbom-netscan/pkg/internal/certinfo"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// ssh adds the component of the SSH server for the command line. Its algorithms
// are those of the SSH service profile that ssh mgmt server-profile names; for
// a list that the profile leaves out, and without a profile, they are all that
// the release supports. A profile that is not named there has no effect.
//
// Releases before 10.0 have other settings instead. When the file has them, what
// they choose is not known, not even the host key.
func (x *extractor) ssh() {
	if x.managementOff("ssh") {
		x.disabled = append(x.disabled, "admin SSH")
		return
	}
	a := x.protocol("PAN-OS admin SSH", "ssh", "", 0)
	name := x.name("server-profile", "", first(x.cfg.Device("deviceconfig/system/ssh/mgmt/server-profile")))
	var profile *tree.Node
	in, missing := "", ""
	switch {
	case name.source != configured && x.cfg.Has(tree.OldSSH):
		missing = "the file has the SSH settings of a release before PAN-OS 10.0, which cbom-netscan does not read"
	case name.source != configured:
		missing = x.notShown("SSH service profile")
	default:
		x.record(a, name)
		profile = x.profile("deviceconfig/system/ssh/profiles/mgmt-profiles/server-profiles", name.text())
		switch {
		case profile != nil:
			in = "SSH service profile " + profile.Entry
		case name.text() == "":
			missing = "the SSH service profile is not known"
		default:
			missing = "the SSH service profile is not in the file"
			x.warnProfile(a.Name, nil, name, "SSH service profile")
		}
	}
	// or returns v, or the default unless the profile is missing.
	or := func(v value, f fallback) value {
		if missing != "" {
			f = fallback{source: missing}
		}
		return v.or(f)
	}
	for _, list := range []struct {
		field    string
		known    options
		fallback fallback
	}{
		{"kex", sshKex, x.sshDefault(func(l sshLists) []string { return l.kex })},
		{"ciphers", sshCiphers, x.sshDefault(func(l sshLists) []string { return l.ciphers })},
		{"mac", sshMACs, x.sshDefault(func(l sshLists) []string { return l.macs })},
	} {
		v := or(x.read(list.field, list.known, in, profile.Members(list.field)...), list.fallback)
		x.record(a, v)
		var options []string
		for _, it := range v.items {
			algorithm, ok := list.known[it.text]
			if !ok {
				a.Proto.Refs = append(a.Proto.Refs, x.addAlgorithm(algo.Unrecognised(it.text), it))
				options = append(options, it.text)
				continue
			}
			a.Proto.Refs = append(a.Proto.Refs, x.algorithm(algorithm, it)...)
			options = append(options, algorithm)
		}
		if list.field == "kex" {
			kexOptions(a, v, options)
		}
	}
	x.hostKeys(a, or(x.hostKeyTypes(profile, in), defaultHostKey))
	a.Proto.Refs = model.Unique(a.Proto.Refs)
	x.inv.Add(a)
}

// hostKeyTypes reads the default host key type of an SSH service profile: an
// element named after the type, with the size as its text, or "all". An option
// that is not documented is flagged and kept, or dropped, as in read.
func (x *extractor) hostKeyTypes(profile *tree.Node, in string) value {
	v := value{field: "default-hostkey", source: unknown, sep: ", "}
	keyType := profile.Get("default-hostkey/key-type")
	if keyType == nil {
		return v
	}
	for _, n := range keyType.Children {
		if n.Text == "" && !n.Odd && n.Name != "all" {
			continue // as if it were not there
		}
		at := x.at(n, in)
		if v.source == unknown {
			v.source, v.at = configured, at
		}
		switch option := n.Name + " " + n.Text; {
		case n.Name == "all":
			v.items = nil
			for _, t := range hostKeyTypes {
				v.items = append(v.items, item{t.option(), at})
			}
			return v
		case hostKeyType(option) != nil:
			v.items = append(v.items, item{option, at})
		case !n.Odd && optionRE.MatchString(n.Name) && optionRE.MatchString(n.Text):
			x.warn("unknown-token", fmt.Sprintf("%s has unknown option %q; kept as unknown", n.Path, n.Text), at)
			v.items = append(v.items, item{option, at})
		default:
			x.warn("unknown-token", keyType.Path+" has a value that is not a valid option; it was dropped and is not shown", at)
		}
	}
	return v
}

// hostKeys adds the host keys of the SSH server. For RSA the option names the
// key only, so the component is the key, not a signature algorithm.
func (x *extractor) hostKeys(a *model.Asset, v value) {
	x.record(a, v)
	for _, it := range v.items {
		switch t := hostKeyType(it.text); {
		case t == nil:
			a.Proto.Refs = append(a.Proto.Refs, x.addAlgorithm(algo.Unrecognised(it.text), it))
		case t.rsa > 0:
			a.Proto.Refs = append(a.Proto.Refs, x.addAlgorithm(certinfo.RSAKey(t.rsa), it))
		default:
			a.Proto.Refs = append(a.Proto.Refs, x.algorithm(t.algorithm, it)...)
		}
	}
}
