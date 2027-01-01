// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/extract"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

const (
	useCertificate = "network ike gateway/gw/authentication certificate local-certificate name = own"
	useIssuers     = "network ike gateway/gw/authentication certificate certificate-profile = peers"
)

// TestCertificateAuthentication: the gateway signs with the key of its own
// certificate; the certificate profile says who may have issued the peer's.
func TestCertificateAuthentication(t *testing.T) {
	const gw = "PAN-OS IKE gateway gw"
	own := "shared certificate/own/public-key = " + certificate(t, "gw-ecdsa")
	root := "shared certificate/root/public-key = " + certificate(t, "lab-root-ca")
	old := "shared certificate/old/public-key = " + certificate(t, "old-expired")
	const algorithms = `
		PAN-OS IKE gateway gw: ike 2
		encr: AES-256-GCM
		prf: PRF-HMAC-SHA384
		ke: ECP-384`

	for _, tc := range []struct {
		name     string
		settings []string
		want     string
		warnings []string
	}{
		{"one issuer", []string{own, root, useIssuers, "shared certificate-profile/peers/CA/root"}, algorithms + `
			auth: ECDSA-P256
			options: ECP-384
			peer: signature (PAN-OS certificate root)
			depends on: PAN-OS certificate own`, nil},
		{"two issuers", []string{own, root, old, useIssuers, "shared certificate-profile/peers/CA/root", "shared certificate-profile/peers/CA/old"}, algorithms + `
			auth: ECDSA-P256
			options: ECP-384
			peer: signature (PAN-OS certificate root, PAN-OS certificate old)
			depends on: PAN-OS certificate own`, []string{"cert-expired"}},
		{"the profile is not in the file", []string{own, root, useIssuers}, algorithms + `
			auth: ECDSA-P256
			options: ECP-384
			peer: signature
			depends on: PAN-OS certificate own`, []string{"unknown-profile"}},
		{"an issuer is not in the file", []string{own, useIssuers, "shared certificate-profile/peers/CA/root"}, algorithms + `
			auth: ECDSA-P256
			options: ECP-384
			peer: signature
			depends on: PAN-OS certificate own`, []string{"unknown-certificate"}},
		{"the certificate is not in the file", nil, algorithms + `
			options: ECP-384
			peer: signature`, []string{"unknown-certificate"}},
		{"the certificate cannot be read", []string{"shared certificate/own/public-key = no certificate"}, algorithms + `
			options: ECP-384
			peer: signature
			depends on: PAN-OS certificate own`, []string{"cert-unparseable"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall("12.1.7", append(tc.settings, ikev2, useProfile, strong, useCertificate)...))
			same(t, r.protocols("PAN-OS IKE"), tc.want)
			r.props(gw, map[string]string{"authentication:value": "certificate", "certificate:value": "own", "pre-shared-key": ""})
			r.warnings(tc.warnings...)
		})
	}
}

// TestSharedCertificateProfile: gateways can share a certificate profile. What
// is wrong with it is said once, and every gateway names its places.
func TestSharedCertificateProfile(t *testing.T) {
	settings := []string{ikeProfile("aes-256-gcm", "non-auth", "group20"), "shared certificate/own/public-key = " + certificate(t, "gw-ecdsa"),
		"shared certificate/root/public-key = " + certificate(t, "lab-root-ca"),
		"shared certificate-profile/peers/CA/root", "shared certificate-profile/peers/CA/lost"}
	for _, gw := range []string{"a", "b"} {
		settings = append(settings, "network ike gateway/"+gw+"/authentication certificate local-certificate name = own",
			"network ike gateway/"+gw+"/authentication certificate certificate-profile = peers",
			"network ike gateway/"+gw+"/protocol ikev2 ike-crypto-profile = p")
	}
	r := run(t, firewall("12.1.7", settings...))
	r.warnings("unknown-certificate")
	if got, want := r.inv.Warnings[0].Message, `certificate profile peers uses the certificate "lost", which is not in the file`; got != want {
		t.Errorf("warning %q, want %q", got, want)
	}
	for _, gw := range []string{"PAN-OS IKE gateway a", "PAN-OS IKE gateway b"} {
		a := r.asset(gw)
		if got := r.names(strings.Fields(a.Properties[model.PropAuthRemoteRefs])...); got != "PAN-OS certificate root" {
			t.Errorf("%s: the peer's issuers are %q", gw, got)
		}
		var places []string
		for _, ev := range a.Evidence {
			if ev.Context == "certificate profile peers" {
				places = append(places, ev.Symbol)
			}
		}
		if want := []string{"shared certificate-profile/peers/CA/root", "shared certificate-profile/peers/CA/lost"}; !slices.Equal(places, want) {
			t.Errorf("%s: places %q, want %q", gw, places, want)
		}
	}
}

// TestIssuerTwice: an entry that the file has twice is one issuer.
func TestIssuerTwice(t *testing.T) {
	config := firewall("12.1.7", ikev2, useProfile, strong, useCertificate, useIssuers, "shared certificate/own/public-key = "+certificate(t, "gw-ecdsa"),
		"shared certificate/root/public-key = "+certificate(t, "lab-root-ca"), "shared certificate-profile/peers/CA/root")
	const ca = "<CA>\n<entry name=\"root\"></entry>"
	if !strings.Contains(config, ca) {
		t.Fatalf("the configuration has no %q", ca)
	}
	cfg, err := tree.Parse(strings.NewReader(strings.Replace(config, ca, ca+`<entry name="root"></entry>`, 1)), "fw.xml")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Warnings) != 1 {
		t.Errorf("the reader has %d warnings, want 1", len(cfg.Warnings))
	}
	inv := model.NewInventory()
	r := &result{t, inv, extract.Extract(cfg, "fw.xml", now, inv)}
	if got := r.names(strings.Fields(r.asset("PAN-OS IKE gateway gw").Properties[model.PropAuthRemoteRefs])...); got != "PAN-OS certificate root" {
		t.Errorf("the peer's issuers are %q", got)
	}
}

// TestPreSharedKey: how the key is stored in the file.
func TestPreSharedKey(t *testing.T) {
	const (
		gw   = "PAN-OS IKE gateway gw"
		path = "network ike gateway/gw/authentication pre-shared-key key"
	)
	for _, tc := range []struct {
		name, setting string
		form          string // of the key, "" when there is none
		warnings      []string
	}{
		{"encrypted", path + " = " + encrypted, "encrypted", nil},
		{"masked", path + " = ********", "masked", nil},
		{"plain text", path + " = " + secret, "plaintext", []string{"plaintext-psk"}},
		{"empty", path, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall("12.1.7", ikev2, useProfile, strong, tc.setting))
			r.warnings(tc.warnings...)
			a := r.asset(gw)
			if got := a.Properties[model.PropAuthRemote]; got != "psk" {
				t.Errorf("peer = %q, want psk", got)
			}
			if tc.form == "" {
				r.props(gw, map[string]string{"authentication:value": "pre-shared-key", "pre-shared-key": "absent"})
				if r.has(gw + " pre-shared key") {
					t.Error("there is a component for a key that the file does not have")
				}
				return
			}
			r.props(gw, map[string]string{"authentication:value": "pre-shared-key", "pre-shared-key": "present"})
			r.props(gw+" pre-shared key", map[string]string{"pre-shared-key:form": tc.form})
			for _, w := range r.inv.Warnings {
				if strings.Contains(w.Message, secret) {
					t.Errorf("a warning shows the key: %s", w.Message)
				}
			}
		})
	}
}

// TestNoAuthentication: a gateway with no method, or two, has an unknown one.
func TestNoAuthentication(t *testing.T) {
	for name, settings := range map[string][]string{
		"none": nil,
		"both": {gatewayKey, useCertificate, "shared certificate/own/public-key = " + certificate(t, "gw-ecdsa")},
	} {
		t.Run(name, func(t *testing.T) {
			r := run(t, firewall("12.1.7", append(settings, ikev2, useProfile, strong)...))
			same(t, r.protocols("PAN-OS IKE"), `
				PAN-OS IKE gateway gw: ike 2
				encr: AES-256-GCM
				prf: PRF-HMAC-SHA384
				ke: ECP-384
				options: ECP-384
				peer: unknown`)
			r.props("PAN-OS IKE gateway gw", map[string]string{"authentication:source": "unknown", "authentication:value": ""})
		})
	}
}

// TestCertificates: every certificate is in the inventory with its key.
func TestCertificates(t *testing.T) {
	r := run(t, firewall("12.1.7",
		"shared certificate/web/public-key = "+certificate(t, "vpn-rsa"),
		"shared certificate/web/private-key = "+encrypted,
		"shared certificate/root/public-key = "+certificate(t, "lab-root-ca"),
		"shared certificate/open/public-key = "+certificate(t, "gw-ecdsa"),
		"shared certificate/open/private-key = -----BEGIN RSA PRIVATE KEY-----\\n"+secret+"\\n-----END RSA PRIVATE KEY-----",
		"shared certificate/odd/public-key = "+certificate(t, "gw-ecdsa"),
		"shared certificate/odd/private-key = "+secret,
		"shared certificate/pending/private-key = "+encrypted,
	))
	r.warnings("plaintext-private-key", "plaintext-private-key", "cert-unparseable")
	for name, form := range map[string]string{"web": "encrypted", "open": "plaintext-pem", "odd": "plaintext", "pending": "encrypted"} {
		r.props("PAN-OS certificate "+name+" private key", map[string]string{"private-key": "present", "private-key:form": form})
	}
	if r.has("PAN-OS certificate root private key") {
		t.Error("there is a component for a private key that the file does not have")
	}
	if got := r.names(r.asset("PAN-OS certificate web").Cert.SubjectPublicKeyRef); got != "PAN-OS certificate web public key" {
		t.Errorf("the public key of web is %q", got)
	}
}

// TestCertificatesOfVirtualSystems: two virtual systems can use one name.
func TestCertificatesOfVirtualSystems(t *testing.T) {
	r := run(t, firewall("12.1.7",
		"shared certificate/web/public-key = "+certificate(t, "vpn-rsa"),
		"vsys/vsys1/certificate/web/public-key = "+certificate(t, "gw-ecdsa"),
		"vsys/vsys2/certificate/web/public-key = "+certificate(t, "lab-root-ca"),
	))
	r.warnings()
	for name, key := range map[string]string{
		"PAN-OS certificate web":              "RSA-2048",
		"PAN-OS certificate web (vsys vsys1)": "ECDSA-P256",
		"PAN-OS certificate web (vsys vsys2)": "ECDSA-P384",
	} {
		public := r.asset(r.names(r.asset(name).Cert.SubjectPublicKeyRef))
		if got := r.names(public.Mat.AlgorithmRef); got != key {
			t.Errorf("%s has a key for %s, want %s", name, got, key)
		}
	}
}

// TestNamesOfVirtualSystems: a setting outside the virtual systems names
// something shared, or, when there is none, what the only virtual system with
// that name has. When several have the name, which one it means is not known.
func TestNamesOfVirtualSystems(t *testing.T) {
	const gw, web = "PAN-OS IKE gateway gw", "PAN-OS admin HTTPS TLS"
	base := []string{ikev2, useProfile, strong, useCertificate, useIssuers, useTLS}
	// has gives a virtual system, or shared, a certificate, a certificate profile
	// and an SSL/TLS service profile with the names that are set.
	has := func(where, key string) string {
		return strings.ReplaceAll(`
			@certificate/own/public-key = `+certificate(t, key)+`
			@certificate/root/public-key = `+certificate(t, "lab-root-ca")+`
			@certificate-profile/peers/CA/root
			@ssl-tls-service-profile/tls/certificate = own
			@ssl-tls-service-profile/tls/protocol-settings min-version = tls1-2
			@ssl-tls-service-profile/tls/protocol-settings max-version = tls1-2`, "@", where)
	}
	auth := func(r *result) string {
		a := r.asset(gw)
		return fmt.Sprintf("%s, %s, %s (%s)", r.names(a.DependsOn...), r.names(a.Proto.IKEAuth...), a.Properties[model.PropAuthRemote],
			r.names(strings.Fields(a.Properties[model.PropAuthRemoteRefs])...))
	}

	t.Run("one virtual system", func(t *testing.T) {
		r := run(t, firewall("12.1.7", append(base, has("vsys/vsys1/", "gw-ecdsa"), "vsys/vsys2/tag/t/color = red")...))
		r.warnings()
		if got, want := auth(r), "PAN-OS certificate own (vsys vsys1), ECDSA-P256, signature (PAN-OS certificate root (vsys vsys1))"; got != want {
			t.Errorf("authentication: %s, want %s", got, want)
		}
		if got := r.names(r.asset(web + " 1.2").DependsOn...); got != "PAN-OS certificate own (vsys vsys1)" {
			t.Errorf("the web interface uses %q", got)
		}
	})
	t.Run("two, and a shared one", func(t *testing.T) {
		r := run(t, firewall("12.1.7", append(base, has("vsys/vsys1/", "gw-ecdsa"), has("vsys/vsys2/", "gw-ecdsa"), has("shared ", "vpn-rsa"))...))
		r.warnings()
		if got, want := auth(r), "PAN-OS certificate own, RSA-2048, signature (PAN-OS certificate root)"; got != want {
			t.Errorf("authentication: %s, want %s", got, want)
		}
		if got := r.names(r.asset(web + " 1.2").DependsOn...); got != "PAN-OS certificate own" {
			t.Errorf("the web interface uses %q", got)
		}
	})
	t.Run("two", func(t *testing.T) {
		r := run(t, firewall("12.1.7", append(base, has("vsys/vsys1/", "gw-ecdsa"), has("vsys/vsys2/", "vpn-rsa"))...))
		r.warnings("ambiguous-name", "ambiguous-name", "ambiguous-name")
		for i, want := range []string{
			`PAN-OS IKE gateway gw uses the certificate "own", which is not a shared one, and several virtual systems have one of this name; which of them applies is not known`,
			`PAN-OS IKE gateway gw uses the certificate profile "peers", which`,
			`PAN-OS admin HTTPS uses the SSL/TLS service profile "tls", which`,
		} {
			if got := r.inv.Warnings[i].Message; !strings.HasPrefix(got, want) {
				t.Errorf("warning %q, want %q", got, want)
			}
		}
		if got, want := auth(r), ", , signature ()"; got != want {
			t.Errorf("authentication: %s, want %s", got, want)
		}
		r.props(gw, map[string]string{"certificate:source": "unknown", "certificate:value": "", "certificate-profile:value": "peers",
			"certificate:unknown-reason": "several virtual systems have a certificate with the name that is set, and which one it means is not known"})
		if got := r.versions("PAN-OS admin HTTPS"); got != "unknown" {
			t.Errorf("versions = %q", got)
		}
		r.notKnown(web, "several virtual systems have an SSL/TLS service profile with the name that is set, and which one applies is not known")
	})
	t.Run("the certificate of a shared profile", func(t *testing.T) {
		r := run(t, firewall("12.1.7", useTLS, "shared ssl-tls-service-profile/tls/certificate = own", "shared ssl-tls-service-profile/tls/protocol-settings min-version = tls1-3",
			"vsys/vsys1/certificate/own/public-key = "+certificate(t, "gw-ecdsa"), "vsys/vsys2/certificate/own/public-key = "+certificate(t, "vpn-rsa")))
		r.warnings("ambiguous-name")
		r.props(web+" 1.3", map[string]string{"certificate:source": "unknown", "certificate:value": ""})
		if got := r.names(r.asset(web + " 1.3").DependsOn...); got != "" {
			t.Errorf("the web interface uses %q", got)
		}
	})
}
