// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/extract"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// TestMetadata: what the CBOM says about the file and what it leaves out.
func TestMetadata(t *testing.T) {
	const (
		read    = "sections-inventoried"
		notRead = "sections-not-inventoried"
		other   = "settings-not-inventoried"
	)
	for _, tc := range []struct {
		name, release string
		settings      []string
		want          map[string]string
		warnings      []string
	}{
		{"nothing", "", nil, nil, []string{"no-inventoried-section"}},
		{"only the built-in profiles", "11.2", []string{builtIn}, map[string]string{"firmware": "11.2", read: "network ike crypto-profiles"}, []string{"no-inventoried-section"}},
		{"a gateway", "12.1.7", []string{gatewayKey, ikev2, useProfile, strong},
			map[string]string{"firmware": "12.1.7", read: "network ike crypto-profiles, network ike gateway"}, nil},
		{"the web interface only", "11.0", []string{"deviceconfig system tls-mode = tlsv1.3-only"},
			map[string]string{"firmware": "11.0", read: "deviceconfig system tls-mode"}, nil},
		{"what is not read", "12.1.7", []string{gatewayKey, ikev2, useProfile, strong,
			"network tunnel global-protect-gateway/gp/ipsec third-id = x", "network macsec crypto-profiles/m/x = y", "deviceconfig system snmp-setting access-setting version v3 users/u/authpwd = " + encrypted},
			map[string]string{"firmware": "12.1.7", read: "network ike crypto-profiles, network ike gateway",
				notRead: "network tunnel global-protect-gateway, network macsec", other: "deviceconfig system snmp-setting"}, []string{"section-not-inventoried"}},
		{"Panorama", "12.1.7", []string{gatewayKey, ikev2, useProfile, strong, "deviceconfig system panorama local-panorama panorama-server = 192.0.2.10"},
			map[string]string{"firmware": "12.1.7", read: "network ike crypto-profiles, network ike gateway", "managed-by-panorama": "yes"}, []string{"managed-by-panorama"}},
		{"Panorama, older releases", "9.1", []string{gatewayKey, ikev2, useProfile, strong, "deviceconfig system panorama-server = 192.0.2.10"},
			map[string]string{"firmware": "9.1", read: "network ike crypto-profiles, network ike gateway", "managed-by-panorama": "yes"}, []string{"managed-by-panorama"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall(tc.release, tc.settings...))
			r.warnings(tc.warnings...)
			want := map[string]string{}
			for k, v := range tc.want {
				want[prefix+k] = v
			}
			if !maps.Equal(r.meta, want) {
				t.Errorf("metadata = %v, want %v", r.meta, want)
			}
			for _, w := range r.inv.Warnings {
				if strings.Contains(w.Message, "192.0.2.10") {
					t.Errorf("a warning shows an address: %s", w.Message)
				}
			}
		})
	}
}

// everything is a configuration that uses every part the extractor reads, and
// has a secret everywhere that PAN-OS stores one, in clear text or not.
func everything(t *testing.T) string {
	key := `-----BEGIN PRIVATE KEY-----\n` + secret + `\n-----END PRIVATE KEY-----`
	const other = "network ike gateway/other/"
	return firewall("12.1.8",
		"shared certificate/own/public-key = "+certificate(t, "gw-ecdsa"), "shared certificate/own/private-key = "+key,
		"shared certificate/root/public-key = "+certificate(t, "lab-root-ca"),
		"shared certificate/web/public-key = "+certificate(t, "vpn-rsa"), "shared certificate/web/private-key = "+encrypted,
		"shared certificate/broken/public-key = "+secret, "shared certificate/broken/private-key = "+secret,
		"shared certificate-profile/peers/CA/root",
		"shared ssl-tls-service-profile/tls/certificate = web", settings+"min-version = tls1-2", pqGroups+"x25519-mlkem768 = yes", settings+"enc-algo-3des = yes",
		useTLS, "deviceconfig system snmp-setting access-setting version v3 users/u/authpwd = "+secret,
		useSSH, server+"kex = [ ecdh-sha2-nistp384 ]", server+"ciphers = [ aes256-gcm aes128-cbc ]", server+"mac = [ hmac-sha1 ]",
		gatewayKey, version+"ikev2-preferred", useProfile, kemOn, "network ike gateway/gw/protocol ikev1 ike-crypto-profile = p",
		"network ike gateway/gw/protocol ikev2 pq-ppk enabled = yes", "network ike gateway/gw/protocol ikev2 pq-ppk keys/one/key = "+secret,
		other+"authentication certificate local-certificate name = own", other+"authentication certificate certificate-profile = peers",
		other+"protocol version = ikev2", other+"protocol ikev2 ike-crypto-profile = p",
		"network ike gateway/plain/authentication pre-shared-key key = "+secret, "network ike gateway/plain/protocol version = ikev1",
		"network ike gateway/off/disabled = yes", "network ike gateway/off/authentication pre-shared-key key = "+secret,
		builtIn, ikeProfile("aes-256-gcm aes-256-cbc", "sha384", "group20 "+secret)+mlkem,
		tunnelGateway, "network tunnel ipsec/t/auto-key ike-gateway/other", tunnelProfile, espProfile("aes-256-gcm", "sha256", "group20")+ipsec+"ake ake-1 = ml-kem-768",
		"network tunnel ipsec/m/manual-key esp encryption algorithm = "+secret,
		"vsys/vsys1/captive-portal enable-captive-portal = yes",
		"vsys/vsys1/global-protect global-protect-portal/p/portal-config ssl-tls-service-profile = tls",
		"vsys/vsys1/global-protect global-protect-gateway/g/ssl-tls-service-profile = tls",
	)
}

// TestNoSecrets: a secret never gets into a component, a warning or the
// metadata, not even in part.
func TestNoSecrets(t *testing.T) {
	config := everything(t)
	if n := strings.Count(config, secret); n < 10 {
		t.Fatalf("the configuration has only %d secrets", n)
	}
	r := run(t, config)
	out, err := json.Marshal([]any{r.inv.Assets, r.inv.Warnings, r.meta})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"c3ludGhldGlj", "PRIVATE KEY", "BEGIN CERTIFICATE", "-AQ=="} {
		if i := strings.Index(string(out), s); i >= 0 {
			t.Errorf("the result has %q: …%s…", s, out[max(0, i-80):min(len(out), i+80)])
		}
	}
}

// TestSameResultEveryTime: components, their order and the warnings do not
// depend on the order of a map.
func TestSameResultEveryTime(t *testing.T) {
	config := everything(t)
	first := run(t, config)
	for range 20 {
		again := run(t, config)
		if !reflect.DeepEqual(again.inv.Assets, first.inv.Assets) || !reflect.DeepEqual(again.inv.Warnings, first.inv.Warnings) || !maps.Equal(again.meta, first.meta) {
			t.Fatal("the result differs from one run to the next")
		}
	}
}

// TestConsistentComponents: every reference has its component, no two
// extractions of one algorithm disagree, and every place is in the file.
func TestConsistentComponents(t *testing.T) {
	config := everything(t)
	lines := strings.Split(config, "\n")
	r := run(t, config)
	ids := map[string]bool{}
	for _, a := range r.inv.Assets {
		if ids[a.ID] {
			t.Errorf("the bom-ref of %s is used twice", a.Name)
		}
		ids[a.ID] = true
	}
	for _, w := range r.inv.Warnings {
		if w.Code == "merge-conflict" {
			t.Error(w.Message)
		}
	}
	for _, a := range r.inv.Assets {
		refs := slices.Clone(a.DependsOn)
		if p := a.Proto; p != nil {
			refs = slices.Concat(refs, p.Refs, p.IKEEncr, p.IKEInteg, p.IKEPRF, p.IKEKE, p.IKEAuth)
			refs = append(refs, strings.Fields(a.Properties[model.PropAuthRemoteRefs])...)
		}
		for _, ref := range refs {
			if !ids[ref] {
				t.Errorf("%s refers to %q, which is no component", a.Name, ref)
			}
		}
		for _, ev := range a.Evidence {
			if ev.Location != "fw.xml" || ev.Line < 1 || ev.Line > len(lines) {
				t.Errorf("%s has evidence at %s:%d", a.Name, ev.Location, ev.Line)
				continue
			}
			// The line has the element that the path ends with.
			last := ev.Symbol[strings.LastIndexAny(ev.Symbol, " /")+1:]
			if line := lines[ev.Line-1]; !strings.Contains(line, last) && !strings.Contains(line, "<member>") {
				t.Errorf("%s: line %d is %q, but the evidence is for %q", a.Name, ev.Line, line, ev.Symbol)
			}
		}
		if a.Alg != nil && a.Alg.Primitive == "unknown" {
			t.Errorf("the catalogue does not know %s", a.Name)
		}
	}
}

// TestEvidenceNamesTheProfile: the evidence of a component says which profile a
// line belongs to, so that a report can tell it from the component's own lines.
func TestEvidenceNamesTheProfile(t *testing.T) {
	r := run(t, everything(t))
	contexts := func(name string) string {
		var out []string
		for _, ev := range r.asset(name).Evidence {
			out = append(out, ev.Context)
		}
		slices.Sort(out)
		return fmt.Sprintf("%q", slices.Compact(out))
	}
	for name, want := range map[string]string{
		"PAN-OS IKE gateway gw":                `["" "IKE crypto profile p"]`,
		"PAN-OS IKE gateway other":             `["" "IKE crypto profile p" "certificate profile peers"]`,
		"PAN-OS IPsec tunnel t":                `["" "IPsec crypto profile e"]`,
		"PAN-OS admin HTTPS TLS 1.3":           `["" "SSL/TLS service profile tls"]`,
		"PAN-OS admin SSH":                     `["" "SSH service profile s"]`,
		"PAN-OS IKE gateway plain":             `["" "IKE crypto profile default"]`,
		"3DES-CBC":                             `["IKE crypto profile default" "SSL/TLS service profile tls"]`,
		"PAN-OS certificate own":               `[""]`,
		"PAN-OS Authentication Portal TLS 1.2": `[""]`,
	} {
		if got := contexts(name); got != want {
			t.Errorf("%s: contexts = %s, want %s", name, got, want)
		}
	}
}

// TestValuesOnOneLine: a file can be one long line, as the XML API returns it.
// The values of a list then have one place, but each counts toward the evidence
// limit, or a small file could give a huge CBOM.
func TestValuesOnOneLine(t *testing.T) {
	var options, settings []string
	for i := range 100 {
		options = append(options, "option-"+strconv.Itoa(i))
	}
	for i := range 3 {
		settings = append(settings, fmt.Sprintf("network ike gateway/%d/protocol ikev2 ike-crypto-profile = p", i))
	}
	config := firewall("12.1.7", append(settings, ikeProfile(strings.Join(options, " "), "sha256", "group20"))...)
	for name, text := range map[string]string{"many lines": config, "one line": strings.ReplaceAll(config, "\n", "")} {
		cfg, err := tree.Parse(strings.NewReader(text), "fw.xml")
		if err != nil {
			t.Fatal(err)
		}
		inv := model.NewInventory()
		inv.Limits.Evidence = 400
		extract.Extract(cfg, "fw.xml", now, inv)
		if inv.Exceeded() == nil {
			t.Errorf("%s: 100 warnings and 3 gateways with 100 values each are within a limit of 400", name)
		}
	}
}

// TestLookupsScale: to look something up must not go through all entries of a
// table each time, or a small file could keep the extractor busy for hours.
func TestLookupsScale(t *testing.T) {
	allocated := func(n int) uint64 {
		var gateways, profiles, tunnels, vsys strings.Builder
		for i := range n {
			fmt.Fprintf(&gateways, `<entry name="g%d"><authentication><certificate><local-certificate><name>c%d</name></local-certificate>`+
				`</certificate></authentication><protocol><ikev2><ike-crypto-profile>p%d</ike-crypto-profile></ikev2></protocol></entry>`, i, i, i)
			fmt.Fprintf(&profiles, `<entry name="p%d"/>`, i)
			fmt.Fprintf(&tunnels, `<entry name="t%d"><auto-key><ike-gateway><entry name="g%d"/></ike-gateway><ipsec-crypto-profile>p%d</ipsec-crypto-profile></auto-key></entry>`, i, i, i)
			fmt.Fprintf(&vsys, `<entry name="v%d"><certificate><entry name="c%d"/></certificate><captive-portal><ssl-tls-service-profile>s</ssl-tls-service-profile></captive-portal></entry>`, i, i)
		}
		cfg, err := tree.Parse(strings.NewReader(`<config version="12.1.0"><devices><entry name="x"><network><ike><crypto-profiles><ike-crypto-profiles>`+
			profiles.String()+`</ike-crypto-profiles><ipsec-crypto-profiles>`+profiles.String()+`</ipsec-crypto-profiles></crypto-profiles><gateway>`+
			gateways.String()+`</gateway></ike><tunnel><ipsec>`+tunnels.String()+`</ipsec></tunnel></network><vsys>`+vsys.String()+`</vsys></entry></devices></config>`), "fw.xml")
		if err != nil {
			t.Fatal(err)
		}
		inv := model.NewInventory()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		extract.Extract(cfg, "fw.xml", now, inv)
		runtime.ReadMemStats(&after)
		if want := 3 * n; len(inv.Assets) < want {
			t.Fatalf("%d components, want at least %d", len(inv.Assets), want)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	allocated(10) // what is allocated once
	if small, large := allocated(500), allocated(2000); large > 6*small {
		t.Errorf("four times the entries need %.1f times the memory, want about 4", float64(large)/float64(small))
	}
}

// TestNotReadSections: the metadata names every part of a configuration that
// uses cryptography and is not read.
func TestNotReadSections(t *testing.T) {
	names := map[string]bool{}
	for _, s := range slices.Concat(tree.NotRead, tree.NotReadSettings) {
		if names[s.Name] || strings.Contains(s.Name, ",") {
			t.Errorf("the name %q is used twice, or has a comma, which separates names", s.Name)
		}
		names[s.Name] = true
	}
}
