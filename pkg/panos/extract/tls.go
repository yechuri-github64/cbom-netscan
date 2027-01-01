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

// tlsServers says from which release each has the TLS 1.3 and the post-quantum
// groups that its profile allows (research notes §2.6), and which can do without
// a profile.
var tlsServers = map[string]struct {
	name          string
	tls13, groups since
	profile       fallback // when the configuration names none
}{
	adminHTTPS:    {"the web interface", since{11, 1, 0}, since{12, 1, 2}, defaultAdminProfile},
	globalProtect: {"GlobalProtect", since{11, 1, 0}, since{12, 1, 8}, fallback{}},
	authPortal:    {"the Authentication Portal", since{12, 2, 0}, since{12, 2, 0}, defaultPortalProfile},
}

// tlsService is a TLS server of the firewall.
type tlsService struct {
	kind     string      // adminHTTPS, globalProtect or authPortal
	name     string      // of its components, without the TLS version
	vsys     *tree.Node  // the virtual system it belongs to, or nil
	n        *tree.Node  // where it is configured, or nil
	settings []value     // its own settings
	profile  *tlsProfile // what it offers
	noTLS13  string      // why it has no TLS 1.3 even when the profile allows it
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
// of the profile (research notes §2.6). In a file of another release it decides
// nothing, and is not read.
func (x *extractor) adminHTTPS() {
	if x.managementOff("https") {
		x.disabled = append(x.disabled, "admin HTTPS")
		return
	}
	system := func(name string) *tree.Node { return first(x.cfg.Device("deviceconfig/system/" + name)) }
	s := tlsService{kind: adminHTTPS, name: "PAN-OS admin HTTPS"}
	profile := system("ssl-tls-service-profile")
	const exclude = "exclude-tlsv1.3"
	mode := value{source: unknown}
	if !x.release.before(11, 0) && !x.release.from(11, 2) {
		mode = x.read("tls-mode", of("tlsv1.3-only", "mixed-mode", exclude), "", system("tls-mode"))
	}
	if mode.source == configured {
		s.settings = append(s.settings, mode)
	}
	switch from := map[string]string{"tlsv1.3-only": "tls1-3", "mixed-mode": "tls1-0"}[mode.text()]; {
	case mode.source == unknown:
		x.setProfile(&s, profile, x.adminDefaults(false))
	case mode.text() == exclude:
		s.noTLS13 = "tls-mode " + exclude + " turns it off"
		x.setProfile(&s, profile, x.adminDefaults(true))
	case from == "":
		s.profile = noTLSProfile("tls-mode has an unknown option")
	case profile != nil && !x.release.before(11, 1):
		const why = "tls-mode and an SSL/TLS service profile are both set, and which of them applies is not documented"
		s.settings = append(s.settings, x.name("ssl-tls-service-profile", "", profile))
		s.profile = noTLSProfile(why)
	case x.incomplete() && !x.release.before(11, 1):
		s.profile = noTLSProfile("tls-mode is set, but " + x.manager + " can set an SSL/TLS service profile, which the file does not show, and which of the two applies is not documented")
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
// 1.2 up to PAN-OS 11.0, and when tls-mode excludes TLS 1.3. For later releases
// it is not documented.
func (x *extractor) adminDefaults(exclude bool) *tlsProfile {
	p := noTLSProfile("the web interface names no SSL/TLS service profile, and what this release offers then is not documented")
	if exclude || x.release.before(11, 1) {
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
	if name.source != configured {
		none := tlsServers[s.kind].profile
		if why := x.notShown("SSL/TLS service profile"); why != "" {
			without, none = noTLSProfile(why), fallback{source: why}
			without.certificate.note = why
		}
		if s.profile = without; none.source != "" {
			s.settings = append(s.settings, name.or(none))
		}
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
	if server := tlsServers[s.kind]; s.noTLS13 == "" && x.release.has(server.tls13) == no {
		s.noTLS13 = fmt.Sprintf("a profile can do so for %s only from PAN-OS %s", server.name, server.tls13)
	}
}

func (x *extractor) tlsProfile(n, vsys *tree.Node) *tlsProfile {
	in := "SSL/TLS service profile " + n.Entry
	settings := n.Get("protocol-settings")
	set := func(name string) value { return x.read(name, yesNo, in, settings.Get(name)) }
	p := &tlsProfile{
		min:         x.read("min-version", of(tlsVersions...), in, settings.Get("min-version")).or(defaultTLSMin),
		max:         x.read("max-version", of(append([]string{newest}, tlsVersions...)...), in, settings.Get("max-version")).or(x.defaultTLSMax()),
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

// versionsOf returns the TLS versions from min-version to max-version, or why
// they are not known. "max" is the newest that the service has. A version that
// it may not have is not listed: when "max" can stand for TLS 1.3 or not, and
// when max-version is not set and its default is not known, the list ends with
// TLS 1.2, with a warning.
func (x *extractor) versionsOf(s tlsService) (versions []string, why string) {
	const tls12, tls13 = 2, 3
	p := s.profile
	name, server := s.name+x.suffix(s.vsys), tlsServers[s.kind]
	from, to := slices.Index(tlsVersions, p.min.text()), slices.Index(tlsVersions, p.max.text())
	switch {
	case from < 0:
		return nil, cmp.Or(p.min.why(), "min-version is not known")
	case to >= 0:
	case p.max.source != unknown && p.max.text() != newest:
		return nil, "max-version is not known"
	case from == tls13, p.max.text() == newest && x.release.has(server.tls13) == yes:
		to = tls13
	case p.max.source == unknown:
		to = tls12
		if s.noTLS13 == "" {
			x.warn("tls-max-version-unknown", fmt.Sprintf("%s: its SSL/TLS service profile does not set max-version, and %s; whether that allows TLS 1.3 is not known, so it is not listed", name, p.max.note), p.min.at)
		}
	default:
		to = tls12
		if !x.release.known {
			x.warn("tls-max-version-unknown", fmt.Sprintf("%s allows the newest TLS version, but the file does not say its PAN-OS release; TLS 1.3, which it has from %s, is not listed", name, server.tls13), p.max.at)
		}
	}
	if to == tls13 && s.noTLS13 != "" {
		at := p.max.at
		if from == tls13 {
			at = p.min.at
		}
		x.warn("tls13-not-available", fmt.Sprintf("%s: its SSL/TLS service profile allows TLS 1.3, but %s; TLS 1.3 is not listed", name, s.noTLS13), at)
		if from == tls13 {
			return nil, "its SSL/TLS service profile allows only TLS 1.3, but " + s.noTLS13
		}
		to = tls12
	}
	if from > to {
		x.warn("tls-version-range-empty", fmt.Sprintf("%s: min-version %s is above max-version %s, so no TLS version is known", name, p.min.text(), p.max.text()), p.min.at)
		return nil, "min-version is above max-version"
	}
	return tlsVersions[from : to+1], ""
}

// addTLS adds a component for each TLS version that a service offers. When the
// versions are not known, one without a version stands for the service.
func (x *extractor) addTLS(s tlsService) {
	if x.full() {
		return
	}
	versions, why := x.versionsOf(s)
	if versions == nil {
		x.addTLSVersion(s, "", why)
	}
	for _, v := range versions {
		x.addTLSVersion(s, v, "")
	}
}

// addTLSVersion adds the component of one version, or of a service whose
// versions are not known, and why.
func (x *extractor) addTLSVersion(s tlsService, version, why string) {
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
		notKnown(a, why)
	case p.keyExchange != nil:
		x.tlsKeyExchange(a, s, version)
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
func (x *extractor) tlsKeyExchange(a *model.Asset, s tlsService, version string) {
	p := s.profile
	var names model.KexList
	if version == "tls1-3" {
		x.postQuantumGroups(a, s, &names)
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

// postQuantumGroups records the post-quantum groups that the profile of a
// service turns on, as options of its TLS 1.3. Services with one profile do not
// all have them from the same release (tlsServers). Those that a service does
// not have are left out, and if that is not known, neither are its options.
func (x *extractor) postQuantumGroups(a *model.Asset, s tlsService, names *model.KexList) {
	server := tlsServers[s.kind]
	has := x.release.has(server.groups)
	if has == unknown && s.kind == adminHTTPS {
		has = yes // it is what the settings came with
	}
	var on *value
	for i, v := range s.profile.groups {
		x.record(a, v)
		if v.text() == no {
			continue
		}
		if on == nil {
			on = &s.profile.groups[i]
		}
		group, ok := tlsGroups[v.field]
		switch {
		case has == no:
			leaveOut(a, "post-quantum-cryptography", "post-quantum groups", fmt.Sprintf("%s has them only from PAN-OS %s", server.name, server.groups))
		case has == unknown:
			names.Add(model.KexUnknown)
			notKnown(a, fmt.Sprintf("the profile turns on post-quantum groups, which %s has from PAN-OS %s, and the file does not name its release exactly", server.name, server.groups))
		case !ok || v.text() != yes:
			names.Add(model.KexUnknown)
			notKnown(a, "the profile has the post-quantum group "+v.field+", or an option for it, that cbom-netscan does not know")
		default:
			add(&a.Proto.Refs, x.algorithm(group, v.items[0])...)
			names.Add(group)
		}
	}
	if on != nil && has != yes {
		what := "they are not counted"
		if has == unknown {
			what = "the file does not name its release exactly, so whether they are used is not known"
		}
		x.warn("pq-groups-not-available", fmt.Sprintf("%s%s: its SSL/TLS service profile turns on post-quantum groups, which %s has only from PAN-OS %s; %s", s.name, x.suffix(s.vsys), server.name, server.groups, what), on.at)
	}
}
