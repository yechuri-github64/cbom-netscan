// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"github.com/yechuri-github64/cbom-netscan/pkg/internal/algo"
	"github.com/yechuri-github64/cbom-netscan/pkg/internal/certinfo"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// ssh adds the component of the SSH server for the command line. Its algorithms
// are those of the SSH service profile that ssh mgmt server-profile names; for
// a list that the profile leaves out, and without a profile, they are all that
// the release supports. A profile that is not named there has no effect.
func (x *extractor) ssh() {
	if x.managementOff("ssh") {
		x.disabled = append(x.disabled, "admin SSH")
		return
	}
	a := x.protocol("PAN-OS admin SSH", "ssh", "", 0)
	name := x.name("server-profile", "", first(x.cfg.Device("deviceconfig/system/ssh/mgmt/server-profile")))
	var profile *tree.Node
	in, missing := "", ""
	if name.source == configured {
		x.record(a, name)
		profile = lastNamed(x.cfg.Device("deviceconfig/system/ssh/profiles/mgmt-profiles/server-profiles/*"), name.text())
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
		var kex model.KexList
		for _, it := range v.items {
			algorithm, ok := list.known[it.text]
			if !ok {
				add(&a.Proto.Refs, x.addAlgorithm(algo.Unrecognised(it.text), it))
				kex.Add(it.text)
				continue
			}
			add(&a.Proto.Refs, x.algorithm(algorithm, it)...)
			kex.Add(algorithm)
		}
		if list.field == "kex" {
			kexOptions(a, v, kex)
		}
	}
	x.hostKeys(a, or(x.hostKeyTypes(profile, in), defaultHostKey))
	x.inv.Add(a)
}

// hostKeyTypes reads the default host key type of an SSH service profile.
func (x *extractor) hostKeyTypes(profile *tree.Node, in string) value {
	keyType := profile.Get("default-hostkey/key-type")
	v := value{field: "default-hostkey", source: unknown, sep: ", "}
	set := func(kind, size string, at model.Evidence) {
		if v.source == unknown {
			v.source, v.at = configured, at
		}
		v.items = append(v.items, item{kind + " " + size, at})
	}
	all := keyType.Get("all")
	for _, t := range hostKeyTypes {
		n := keyType.Get(t.kind)
		switch {
		case all != nil:
			set(t.kind, t.size, x.at(all, in))
		case n != nil && n.Text == t.size:
			set(t.kind, t.size, x.at(n, in))
		}
	}
	return v
}

// hostKeys adds the host keys of the SSH server. For RSA the option names the
// key only, so the component is the key, not a signature algorithm.
func (x *extractor) hostKeys(a *model.Asset, v value) {
	x.record(a, v)
	for _, it := range v.items {
		for _, t := range hostKeyTypes {
			switch {
			case it.text != t.kind+" "+t.size:
			case t.rsa > 0:
				add(&a.Proto.Refs, x.addAlgorithm(certinfo.RSAKey(t.rsa), it))
			default:
				add(&a.Proto.Refs, x.algorithm(t.algorithm, it)...)
			}
		}
	}
}
