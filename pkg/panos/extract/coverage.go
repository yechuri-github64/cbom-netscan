// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// inventoried are the parts of a configuration that the extractor reads.
var inventoried = []tree.Section{
	{Name: "certificate", Paths: []string{"{shared,devices/*/vsys/*}/certificate/*"}},
	{Name: "certificate-profile", Paths: []string{"{shared,devices/*/vsys/*}/certificate-profile/*"}},
	{Name: "ssl-tls-service-profile", Paths: []string{"{shared,devices/*/vsys/*}/ssl-tls-service-profile/*"}},
	{Name: "captive-portal", Paths: []string{"devices/*/vsys/*/captive-portal"}},
	{Name: "deviceconfig system ssh", Paths: []string{"devices/*/deviceconfig/system/ssh/{mgmt,profiles/mgmt-profiles}"}},
	{Name: "deviceconfig system ssl-tls-service-profile", Paths: []string{"devices/*/deviceconfig/system/ssl-tls-service-profile"}},
	{Name: "deviceconfig system tls-mode", Paths: []string{"devices/*/deviceconfig/system/tls-mode"}},
	{Name: "global-protect global-protect-gateway", Paths: []string{"devices/*/vsys/*/global-protect/global-protect-gateway/*"}},
	{Name: "global-protect global-protect-portal", Paths: []string{"devices/*/vsys/*/global-protect/global-protect-portal/*"}},
	{Name: "network ike crypto-profiles", Paths: []string{"devices/*/network/ike/crypto-profiles/{ike-crypto-profiles,ipsec-crypto-profiles}/*"}},
	{Name: "network ike gateway", Paths: []string{"devices/*/network/ike/gateway/*"}},
	{Name: "network tunnel ipsec", Paths: []string{"devices/*/network/tunnel/ipsec/*/auto-key"}},
}

// ordinary are inventoried parts that say nothing about this firewall: every
// file has the built-in crypto profiles.
const ordinary = "network ike crypto-profiles"

// metadata returns the metadata properties of the CBOM, and warns about what
// the inventory leaves out.
func (x *extractor) metadata() map[string]string {
	m := map[string]string{}
	set := func(key string, names []string) {
		if len(names) > 0 {
			m[prefix+key] = strings.Join(names, ", ")
		}
	}
	if fw := x.cfg.Firmware(); fw != "" {
		m[prefix+"firmware"] = fw
	}
	read, missing := x.present(inventoried), x.present(tree.NotRead)
	set("sections-inventoried", read)
	set("sections-not-inventoried", missing)
	set("settings-not-inventoried", x.present(tree.NotReadSettings))
	set("disabled", x.disabled)

	here := model.Evidence{Location: x.loc, Line: x.cfg.Line}
	if len(read) == 0 || len(read) == 1 && read[0] == ordinary {
		x.warn("no-inventoried-section", "the file configures no IKE gateway, IPsec tunnel, TLS or SSH service, and has no certificate; what the CBOM has is PAN-OS defaults, not read from this file", here)
	}
	if len(missing) > 0 {
		x.warn("section-not-inventoried", "the CBOM does not cover the certificates, keys, or protocols in these sections yet: "+strings.Join(missing, ", "), here)
	}
	if len(x.disabled) > 0 {
		x.warn("disabled-not-inventoried", "these are disabled in the configuration, so the CBOM leaves them out: "+strings.Join(x.disabled, ", "), here)
	}
	if n := x.panorama(); n != nil {
		m[prefix+"managed-by-panorama"] = yes
		x.warn("managed-by-panorama", "a Panorama server manages this firewall; an exported configuration does not show the settings that Panorama pushes, the output of show config merged does", x.at(n, ""))
	}
	return m
}

func (x *extractor) present(sections []tree.Section) []string {
	var names []string
	for _, s := range sections {
		if x.cfg.Has(s) {
			names = append(names, s.Name)
		}
	}
	return names
}

// panorama returns the setting that names a Panorama server, or nil.
func (x *extractor) panorama() *tree.Node {
	for _, name := range []string{"panorama", "panorama-server"} {
		if n := first(x.cfg.Device("deviceconfig/system/" + name)); n != nil {
			return n
		}
	}
	return nil
}
