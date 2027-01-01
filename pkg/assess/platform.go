// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"slices"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// platform is what the assessment has to know about the operating system of a
// firewall: what its extractor calls things in the CBOM, and the tables of
// facts and changes made from its vendor's documents. Everything else in a CBOM
// is the same for all.
type platform struct {
	os      string // its name, with which the names of its components start
	prefix  string // starts the names of the properties its extractor records
	facts   func() (*rules.FactSet, error)
	changes func() (*rules.ChangeSet, error)

	// service names the TLS service that a protocol belongs to, such as
	// "admin-https-tls", or is "" when its settings do not tell.
	service func(*Component) string
	// ownCertificates are the settings that name the certificates with which
	// a protocol proves who it is. The component of such a certificate is
	// named certificate and then the name that the setting has.
	ownCertificates []string
	certificate     string
	// missingNote is the note on a certificate that the settings name and the
	// configuration does not have.
	missingNote string
	// fallback is why no change makes a post-quantum key exchange that a TLS
	// service offers the only one that it accepts, or "".
	fallback string
	// managers are what can manage the firewall, by the name that its extractor
	// records, and what a configuration without settings from there may lack.
	managers map[string]string
}

var fortiOS = &platform{
	os:              "FortiOS",
	prefix:          "cbom-netscan:fortios:",
	facts:           rules.FortiOSFacts,
	changes:         rules.FortiOSChanges,
	service:         fortiOSService,
	ownCertificates: []string{"certificate", "servercert", "admin-server-cert"},
	certificate:     "FortiOS certificate local ",
	missingNote:     rules.NoteCertNotInBackup,
}

var panOS = &platform{
	os:              "PAN-OS",
	prefix:          "cbom-netscan:panos:",
	facts:           rules.PANOSFacts,
	changes:         rules.PANOSChanges,
	service:         panOSService,
	ownCertificates: []string{"certificate"},
	certificate:     "PAN-OS certificate ",
	missingNote:     rules.NoteCertNotInConfig,
	fallback:        "PAN-OS has no documented setting that makes it the only one",
	managers: map[string]string{
		"Panorama":             "Panorama manages this firewall, and the configuration has no settings from a Panorama template. If there is a template for it, tunnels and settings are missing here. The output of the command show config merged has them.",
		"Strata Cloud Manager": "Strata Cloud Manager manages this firewall, and the configuration marks no setting as coming from there. Tunnels and settings that Strata Cloud Manager sets may be missing here.",
	},
}

// platforms are the operating systems that cbom-netscan reads.
var platforms = []*platform{fortiOS, panOS}

// platformWith returns the platform whose extractor recorded properties, or nil
// when they have none of an extractor.
func platformWith(props map[string]string) *platform {
	for _, p := range platforms {
		for name := range props {
			if strings.HasPrefix(name, p.prefix) {
				return p
			}
		}
	}
	return nil
}

// lookup returns what a platform's extractor recorded under a name, and
// whether it did.
func (p *platform) lookup(props map[string]string, name string) (string, bool) {
	if p == nil {
		return "", false
	}
	v, ok := props[p.prefix+name]
	return v, ok
}

// property is what a platform's extractor recorded under a name, or "".
func (p *platform) property(props map[string]string, name string) string {
	v, _ := p.lookup(props, name)
	return v
}

// noCertificate is why the settings name no certificate for a protocol, where a
// platform's extractor recorded that, or "".
func (p *platform) noCertificate(comp *Component) string {
	if p == nil {
		return ""
	}
	for _, setting := range p.ownCertificates {
		if why := p.property(comp.Properties, setting+":unknown-reason"); why != "" {
			return clip(why, 200)
		}
	}
	return ""
}

// noHostKey is why the host key of an SSH server is not known, where a
// platform's extractor recorded that, or "".
func (p *platform) noHostKey(comp *Component) string {
	return clip(p.property(comp.Properties, "default-hostkey:unknown-reason"), 200)
}

// incomplete says why the configuration that a CBOM was made from may lack
// settings of the device, or is "": something manages the device, and the
// configuration has nothing that came from there.
func (p *platform) incomplete(props map[string]string) string {
	if p.property(props, "template-settings") != "no" {
		return ""
	}
	return p.managers[p.property(props, "managed-by")]
}

// origin is the platform of the device that a CBOM describes; it is nil when
// the CBOM names none, as another tool's does.
type origin struct {
	*platform
	// all is set when the CBOM's metadata says so, and so for every component
	// that does not say otherwise.
	all bool
}

// originOf reads the platform from the metadata or, in a CBOM that lost its
// metadata, such as a merged one, from the first component that has one.
func originOf(c *CBOM) origin {
	if p := platformWith(c.Properties); p != nil {
		return origin{p, true}
	}
	for _, comp := range c.Components {
		if comp.from != nil {
			return origin{comp.from, false}
		}
	}
	return origin{}
}

// has reports whether a component comes from a device of this platform. The
// commands of its change table make sense nowhere else.
func (o origin) has(comp *Component) bool {
	if comp.from != nil {
		return comp.from == o.platform
	}
	return o.all
}

// serviceOf names the TLS service that a protocol belongs to, or is "" when
// the CBOM does not tell.
func serviceOf(comp *Component) string {
	if comp.from == nil {
		return ""
	}
	return comp.from.service(comp)
}

// defaultsTable is the table of firmware defaults that some of a component's
// values come from, or "" when every value is configured or unknown.
func defaultsTable(comp *Component) string {
	return comp.from.property(comp.Properties, "defaults-table")
}

// panOSService is the TLS service that the extractor for PAN-OS records.
func panOSService(comp *Component) string {
	if s := comp.from.property(comp.Properties, "service"); slices.Contains(rules.FactServices, s) {
		return s
	}
	return ""
}

// fortiOSService tells the TLS services of FortiOS apart by the settings that a
// CBOM records on them: "admin-https-tls" (admin-server-cert, admin-https-*)
// and "ssl-vpn-tls" (servercert, tls-groups, ssl-*-proto-ver).
func fortiOSService(comp *Component) string {
	var admin, sslvpn bool
	for k := range comp.Properties {
		rest, ok := strings.CutPrefix(k, comp.from.prefix)
		if !ok {
			continue
		}
		switch {
		case strings.HasPrefix(rest, "admin-server-cert:"), strings.HasPrefix(rest, "admin-https-"):
			admin = true
		case strings.HasPrefix(rest, "servercert:"), strings.HasPrefix(rest, "tls-groups:"),
			strings.HasPrefix(rest, "ssl-min-proto-ver:"), strings.HasPrefix(rest, "ssl-max-proto-ver:"):
			sslvpn = true
		}
	}
	switch {
	case admin && !sslvpn:
		return "admin-https-tls"
	case sslvpn && !admin:
		return "ssl-vpn-tls"
	}
	return ""
}
