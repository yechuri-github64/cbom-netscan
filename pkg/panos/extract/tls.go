// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/yechuri-github64/cbom-netscan/pkg/internal/certinfo"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// The TLS servers of the firewall, as the service property names them.
const (
	adminHTTPS    = "admin-https-tls"
	globalProtect = "globalprotect-tls"
	authPortal    = "auth-portal-tls"
)

// tlsService is a TLS server of the firewall.
type tlsService struct {
	kind     string      // adminHTTPS, globalProtect or authPortal
	name     string      // of its components, without the TLS version
	vsys     *tree.Node  // the virtual system it belongs to, or nil
	n        *tree.Node  // where it is configured, or nil
	settings []value     // its own settings
	profile  *tlsProfile // what it offers
}

// tlsProfile is what an SSL/TLS service profile sets, or what a service without
// one offers.
type tlsProfile struct {
	min, max, certificate value
	own                   certinfo.Refs
	algorithms            []value          // the settings for ciphers and hashes that the profile has
	keyExchange           map[string]value // keyxchg-algo-rsa, -dhe and -ecdhe; nil when they are not known
	groups                []value          // the post-quantum groups that the profile has
}

// tls adds the TLS components of the web interface, of each GlobalProtect
// portal and gateway, and of the Authentication Portal.
func (x *extractor) tls() {
	x.adminHTTPS()
	for _, vsys := range x.vsys {
		for _, n := range vsys.Entries("global-protect/global-protect-portal") {
			x.globalProtect("portal", vsys, n, n.Get("portal-config/ssl-tls-service-profile"))
		}
		for _, n := range vsys.Entries("global-protect/global-protect-gateway") {
			x.globalProtect("gateway", vsys, n, n.Get("ssl-tls-service-profile"))
		}
		x.authenticationPortal(vsys)
	}
}

// adminHTTPS adds the web interface. PAN-OS 11.0 and 11.1 have a second
// setting for it, tls-mode: unless that is exclude-tlsv1.3, it takes the place
// of the profile (research notes §2.6).
func (x *extractor) adminHTTPS() {
	if x.managementOff("https") {
		x.disabled = append(x.disabled, "admin HTTPS")
		return
	}
	system := func(name string) *tree.Node { return first(x.cfg.Device("deviceconfig/system/" + name)) }
	s := tlsService{kind: adminHTTPS, name: "PAN-OS admin HTTPS"}
	profile := system("ssl-tls-service-profile")
	mode := x.read("tls-mode", of("tlsv1.3-only", "mixed-mode", "exclude-tlsv1.3"), "", system("tls-mode"))
	if mode.source == configured {
		s.settings = append(s.settings, mode)
	}
	switch from := map[string]string{"tlsv1.3-only": "tls1-3", "mixed-mode": "tls1-0"}[mode.text()]; {
	case mode.source == unknown, mode.text() == "exclude-tlsv1.3":
		x.setProfile(&s, profile, x.adminDefaults())
	case from == "":
		s.profile = noTLSProfile("tls-mode has an unknown option")
	case profile != nil && x.release.from(11, 1):
		const why = "tls-mode and an SSL/TLS service profile are both set, and which of them applies is not documented"
		s.settings = append(s.settings, x.name("ssl-tls-service-profile", "", profile))
		s.profile = noTLSProfile(why)
	default:
		s.profile = &tlsProfile{
			min:         value{field: "min-version", source: unknown}.or(fallback{[]string{from}, docTLSMode}),
			max:         value{field: "max-version", source: unknown}.or(fallback{[]string{"tls1-3"}, docTLSMode}),
			certificate: x.name("certificate", "", system("certificate")),
		}
		if c := &s.profile.certificate; c.text() != "" {
			s.profile.own = x.certificateNamed(s.name, c, nil)
		}
	}
	x.addTLS(s)
}

// adminDefaults is what the web interface offers without a profile: TLS 1.0 to
// 1.2 up to PAN-OS 11.0; for later releases it is not documented.
func (x *extractor) adminDefaults() *tlsProfile {
	p := noTLSProfile("the web interface names no SSL/TLS service profile, and what this release offers then is not documented")
	if x.release.before(11, 1) {
		p.min = value{field: "min-version", source: unknown}.or(fallback{[]string{"tls1-0"}, docTLSMode})
		p.max = value{field: "max-version", source: unknown}.or(fallback{[]string{"tls1-2"}, docTLSMode})
	}
	p.certificate.note = "without an SSL/TLS service profile, PAN-OS uses a predefined certificate, which the file does not have"
	return p
}

// managementOff reports whether a management service, https or ssh, is turned
// off on the management interface, and no interface management profile turns it
// on for another interface.
func (x *extractor) managementOff(service string) bool {
	if !isYes(first(x.cfg.Device("deviceconfig/system/service/disable-" + service))) {
		return false
	}
	return !slices.ContainsFunc(x.cfg.Device("network/profiles/interface-management-profile/*/"+service), isYes)
}

func first(nodes []*tree.Node) *tree.Node {
	if len(nodes) == 0 {
		return nil
	}
	return nodes[0]
}

// globalProtect adds a GlobalProtect portal or gateway. ref is the setting that
// names its profile, or nil.
func (x *extractor) globalProtect(kind string, vsys, n, ref *tree.Node) {
	s := tlsService{kind: globalProtect, name: "PAN-OS GlobalProtect " + kind + " " + n.Entry, vsys: vsys, n: n}
	x.setProfile(&s, ref, noTLSProfile("the "+kind+" names no SSL/TLS service profile, and what PAN-OS offers then is not documented"))
	x.addTLS(s)
}

// authenticationPortal adds the Authentication Portal of a virtual system that
// has one configured.
func (x *extractor) authenticationPortal(vsys *tree.Node) {
	n := vsys.Get("captive-portal")
	if n == nil {
		return
	}
	on := x.read("enable-captive-portal", yesNo, "", n.Get("enable-captive-portal")).or(defaultPortal)
	if on.text() == no {
		x.disabled = append(x.disabled, "Authentication Portal"+x.suffix(vsys))
		return
	}
	s := tlsService{kind: authPortal, name: "PAN-OS Authentication Portal", vsys: vsys, n: n, settings: []value{on}}
	x.setProfile(&s, n.Get("ssl-tls-service-profile"), x.portalDefaults())
	x.addTLS(s)
}

// portalDefaults is what an Authentication Portal without a profile offers.
func (x *extractor) portalDefaults() *tlsProfile {
	p := noTLSProfile("it depends on the release, and the file does not say its release")
	p.certificate.note = "without an SSL/TLS service profile, PAN-OS uses its local default certificate, which the file does not have"
	if !x.release.known {
		return p
	}
	to := "tls1-2"
	if x.release.from(12, 2) {
		to = "tls1-3"
	}
	p.min = value{field: "min-version", source: unknown}.or(fallback{[]string{"tls1-2"}, docPortal})
	p.max = value{field: "max-version", source: unknown}.or(fallback{[]string{to}, docPortal})
	return p
}

// setProfile gives a service the profile that ref names, or without when the
// service names none.
func (x *extractor) setProfile(s *tlsService, ref *tree.Node, without *tlsProfile) {
	name := x.name("ssl-tls-service-profile", "", ref)
	s.profile = without
	if name.source != configured {
		return
	}
	s.settings = append(s.settings, name)
	if name.text() == "" {
		s.profile = noTLSProfile("the SSL/TLS service profile is not known")
		return
	}
	n, vsys, several := x.find("ssl-tls-service-profile", name.text(), s.vsys)
	switch {
	case several:
		x.warnSeveral(s.name+x.suffix(s.vsys), "SSL/TLS service profile", name)
		s.profile = noTLSProfile("several virtual systems have an SSL/TLS service profile with the name that is set, and which one applies is not known")
		return
	case n == nil:
		x.warnProfile(s.name+x.suffix(s.vsys), ref, name, "SSL/TLS service profile")
		s.profile = noTLSProfile("the SSL/TLS service profile is not in the file")
		return
	}
	if x.tlsProfiles[n] == nil {
		x.tlsProfiles[n] = x.tlsProfile(n, vsys)
	}
	s.profile = x.tlsProfiles[n]
}

func (x *extractor) tlsProfile(n, vsys *tree.Node) *tlsProfile {
	in := "SSL/TLS service profile " + n.Entry
	settings := n.Get("protocol-settings")
	set := func(name string) value { return x.read(name, yesNo, in, settings.Get(name)) }
	p := &tlsProfile{
		min:         x.read("min-version", of(tlsVersions...), in, settings.Get("min-version")).or(defaultTLSMin),
		max:         x.read("max-version", of(append([]string{newest}, tlsVersions...)...), in, settings.Get("max-version")).or(defaultTLSMax),
		certificate: x.name("certificate", in, n.Get("certificate")),
		keyExchange: map[string]value{},
	}
	if p.certificate.text() != "" {
		p.own = x.certificateNamed(in, &p.certificate, vsys)
	}
	for _, a := range tlsAlgorithms {
		if v := set(a.setting); v.source == configured {
			p.algorithms = append(p.algorithms, v)
		}
	}
	for _, name := range []string{keyxchgRSA, keyxchgDHE, keyxchgECDHE} {
		p.keyExchange[name] = set(name).or(defaultTLSKeyExchange)
	}
	if pq := settings.Get("post-quantum-cryptography"); pq != nil {
		for _, g := range pq.Children {
			if v := x.read(g.Name, yesNo, in, g); v.source == configured {
				p.groups = append(p.groups, v)
			}
		}
	}
	return p
}

func noTLSProfile(why string) *tlsProfile {
	return &tlsProfile{
		min:         value{field: "min-version", source: unknown, note: why},
		max:         value{field: "max-version", source: unknown, note: why},
		certificate: value{field: "certificate", source: unknown},
	}
}

// versionsOf returns the TLS versions from min-version to max-version. "max" is
// the newest that the service has: TLS 1.3 from PAN-OS 11.1, and for the
// Authentication Portal from 12.2 (research notes §2.6). It returns nil when
// they are not known.
func (x *extractor) versionsOf(s tlsService) []string {
	const tls12, tls13 = 2, 3
	p := s.profile
	from, to := slices.Index(tlsVersions, p.min.text()), slices.Index(tlsVersions, p.max.text())
	major, minor := 11, 1
	if s.kind == authPortal {
		major, minor = 12, 2
	}
	if p.max.text() == newest {
		switch {
		case x.release.from(major, minor) || from == tls13:
			to = tls13
		case x.release.known:
			to = tls12
		default:
			to = tls12
			x.warn("tls-max-version-unknown", fmt.Sprintf("%s%s allows the newest TLS version, but the file does not say its PAN-OS release; TLS 1.3, which it has from %d.%d, is not listed", s.name, x.suffix(s.vsys), major, minor), p.max.at)
		}
	}
	if s.kind == authPortal && to == tls13 && x.release.before(major, minor) {
		at := p.max.at
		if from == tls13 {
			at = p.min.at
		}
		x.warn("tls13-not-available", fmt.Sprintf("%s%s: its SSL/TLS service profile allows TLS 1.3, which the portal has only from PAN-OS %d.%d; TLS 1.3 is not listed", s.name, x.suffix(s.vsys), major, minor), at)
		if from == tls13 {
			return nil
		}
		to = tls12
	}
	switch {
	case from < 0 || to < 0:
		return nil
	case from > to:
		x.warn("tls-version-range-empty", fmt.Sprintf("%s%s: min-version %s is above max-version %s, so no TLS version is known", s.name, x.suffix(s.vsys), p.min.text(), p.max.text()), p.min.at)
		return nil
	}
	return tlsVersions[from : to+1]
}

// addTLS adds a component for each TLS version that a service offers. When the
// versions are not known, one without a version stands for the service.
func (x *extractor) addTLS(s tlsService) {
	if x.full() {
		return
	}
	versions := x.versionsOf(s)
	if versions == nil {
		versions = []string{""}
	}
	for _, v := range versions {
		x.addTLSVersion(s, v)
	}
}

func (x *extractor) addTLSVersion(s tlsService, version string) {
	label := s.name + " TLS"
	if version != "" {
		label += " " + versionNames[version]
	}
	a := x.protocol(label+x.suffix(s.vsys), "tls", versionNames[version], 0)
	if s.n != nil {
		a.Line = s.n.Line
	}
	p := s.profile
	a.Properties[prefix+"service"] = s.kind
	x.record(a, s.settings...)
	x.record(a, p.min, p.max)
	if p.certificate.source == configured || p.certificate.note != "" {
		x.record(a, p.certificate)
	}
	if p.own.Cert != "" {
		add(&a.DependsOn, p.own.Cert)
		add(&a.Proto.Refs, p.own.Cert)
	}
	x.tlsAlgorithms(a, p, version)
	switch {
	case version == "":
		notKnown(a, cmp.Or(p.min.note, p.max.note, "its TLS version is not known"))
	case p.keyExchange != nil:
		x.tlsKeyExchange(a, p, version)
	case version == "tls1-3":
		notKnown(a, "without an SSL/TLS service profile, what TLS 1.3 offers is not documented")
	}
	x.inv.Add(a)
}

// tlsAlgorithms records the ciphers and hashes that a profile turns on or off
// by name, those that the TLS version can use. The rest of the cipher suites
// follow from the version (research notes §2.6), and are not listed there.
func (x *extractor) tlsAlgorithms(a *model.Asset, p *tlsProfile, version string) {
	a.Properties[prefix+"cipher-suites"] = unknown
	at := slices.Index(tlsVersions, version)
	for _, v := range p.algorithms {
		i := slices.IndexFunc(tlsAlgorithms, func(t tlsAlgorithm) bool { return t.setting == v.field })
		t := tlsAlgorithms[i]
		if at < slices.Index(tlsVersions, t.from) || at > slices.Index(tlsVersions, t.to) {
			continue
		}
		x.record(a, v)
		if v.text() == yes {
			add(&a.Proto.Refs, x.algorithm(t.algorithm, v.items[0])...)
		}
	}
}

// tlsKeyExchange records the key exchange options of a TLS version: ECDHE and
// DHE unless the profile turns them off, and in TLS 1.3 the post-quantum groups
// that it turns on. The profile does not name the classical groups.
//
// With ECDHE and DHE off, what TLS 1.3 does with a client that has none of the
// post-quantum groups is not documented (research notes §2.6), so the options
// are not all known.
//
// Up to TLS 1.2, keyxchg-algo-rsa lets a client encrypt the key with the
// server's RSA key instead. That is recorded, but it is no key exchange option.
func (x *extractor) tlsKeyExchange(a *model.Asset, p *tlsProfile, version string) {
	var names model.KexList
	if version == "tls1-3" {
		for _, v := range p.groups {
			x.record(a, v)
			if v.text() == no {
				continue
			}
			group, ok := tlsGroups[v.field]
			if !ok || v.text() != yes {
				names.Add(model.KexUnknown)
				notKnown(a, "the profile has the post-quantum group "+v.field+", or an option for it, that cbom-netscan does not know")
				continue
			}
			add(&a.Proto.Refs, x.algorithm(group, v.items[0])...)
			names.Add(group)
		}
	} else {
		x.record(a, p.keyExchange[keyxchgRSA])
	}
	classical := false
	for _, c := range []struct{ setting, algorithm string }{{keyxchgECDHE, "ECDHE"}, {keyxchgDHE, "DHE"}} {
		v := p.keyExchange[c.setting]
		x.record(a, v)
		switch v.text() {
		case yes:
			add(&a.Proto.Refs, x.algorithm(c.algorithm, v.items[0])...)
			names.Add(c.algorithm)
			classical = true
		case no:
		default:
			names.Add(model.KexUnknown)
			notKnown(a, c.setting+" has an option that cbom-netscan does not know")
		}
	}
	if !classical && version == "tls1-3" {
		names.Add(model.KexUnknown)
		notKnown(a, "the profile turns ECDHE and DHE off, and what TLS 1.3 then does with a client that has no post-quantum group is not documented")
	}
	if len(names) > 0 {
		a.Properties[model.PropKexOptions] = names.String()
	}
}
