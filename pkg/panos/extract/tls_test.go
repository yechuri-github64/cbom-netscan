// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract_test

import (
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

const (
	useTLS   = "deviceconfig system ssl-tls-service-profile = tls"
	settings = "\nshared ssl-tls-service-profile/tls/protocol-settings "
	pqGroups = settings + "post-quantum-cryptography keyxchg-algo-"
)

// versions are the TLS versions of the components whose name starts with name.
func (r *result) versions(name string) string {
	var out []string
	for _, a := range r.inv.Assets {
		if a.Proto != nil && a.Proto.Type == "tls" && strings.HasPrefix(a.Name, name) {
			v := a.Proto.Version
			if v == "" {
				v = "unknown"
			}
			out = append(out, v)
		}
	}
	return strings.Join(out, " ")
}

// TestTLSVersions: which versions a service with a profile offers.
func TestTLSVersions(t *testing.T) {
	const min, max = settings + "min-version = ", settings + "max-version = "
	for _, tc := range []struct {
		name, release, profile string
		want                   string
		warnings               []string
	}{
		{"one version", "12.1.7", min + "tls1-3" + max + "tls1-3", "1.3", nil},
		{"two versions", "12.1.7", min + "tls1-2" + max + "tls1-3", "1.2 1.3", nil},
		{"max on 11.1", "11.1.4", min + "tls1-2" + max + "max", "1.2 1.3", nil},
		{"max on 11.0", "11.0", min + "tls1-2" + max + "max", "1.2", nil},
		{"max on 10.2", "10.2.9", min + "tls1-1" + max + "max", "1.1 1.2", nil},
		{"max without a release", "", min + "tls1-2" + max + "max", "1.2", []string{"tls-max-version-unknown"}},
		{"max with the newest version as the lowest", "11.1.4", min + "tls1-3" + max + "max", "1.3", nil},
		{"up to TLS 1.3 on 11.0", "11.0", min + "tls1-2" + max + "tls1-3", "1.2", []string{"tls13-not-available"}},
		{"only TLS 1.3 on 10.2", "10.2.9", min + "tls1-3" + max + "max", "unknown", []string{"tls13-not-available"}},
		{"only TLS 1.3 without a release", "", min + "tls1-3" + max + "max", "1.3", nil},
		{"defaults on 10.2", "10.2.9", settings + "auth-algo-sha1 = no", "1.0 1.1 1.2", nil},
		{"defaults on 11.1", "11.1.4", settings + "auth-algo-sha1 = no", "1.0 1.1 1.2 1.3", nil},
		{"defaults on 11.2", "11.2.7", settings + "auth-algo-sha1 = no", "1.0 1.1 1.2", []string{"tls-max-version-unknown"}},
		{"defaults without a release", "", settings + "auth-algo-sha1 = no", "1.0 1.1 1.2", []string{"tls-max-version-unknown"}},
		{"only a lowest version on 12.1", "12.1.7", min + "tls1-3", "1.3", nil},
		{"the lowest is above the highest", "12.1.7", min + "tls1-2" + max + "tls1-1", "unknown", []string{"tls-version-range-empty"}},
		{"a lowest that is not documented", "12.1.7", min + "tls1-4" + max + "tls1-3", "unknown", []string{"unknown-token"}},
		{"a highest that is not documented", "12.1.7", min + "tls1-2" + max + "tls1-4", "unknown", []string{"unknown-token"}},
		{"a highest that is not documented, above TLS 1.3", "12.1.7", min + "tls1-3" + max + "tls1-4", "unknown", []string{"unknown-token"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall(tc.release, useTLS, tc.profile))
			r.warnings(tc.warnings...)
			if got := r.versions("PAN-OS admin HTTPS"); got != tc.want {
				t.Errorf("versions = %q, want %q", got, tc.want)
			}
			if tc.want == "unknown" && r.asset("PAN-OS admin HTTPS TLS").Properties[model.PropKexUnknownReason] == "" {
				t.Error("nothing says why the options are not known")
			}
		})
	}
	r := run(t, firewall("10.2.9", useTLS, min+"tls1-3"+max+"max"))
	r.notKnown("PAN-OS admin HTTPS TLS", "its SSL/TLS service profile allows only TLS 1.3, but a profile can do so for the web interface only from PAN-OS 11.1")
	r = run(t, firewall("12.1.7", useTLS, min+"tls1-2"))
	r.props("PAN-OS admin HTTPS TLS 1.2", map[string]string{"max-version:source": "unknown", "max-version:value": "",
		"max-version:unknown-reason": "its default is documented only for releases before PAN-OS 11.2"})
}

// TestAdminHTTPSWithoutProfile: up to PAN-OS 11.0 the default is documented.
func TestAdminHTTPSWithoutProfile(t *testing.T) {
	for release, want := range map[string]string{"10.2.9": "1.0 1.1 1.2", "11.0": "1.0 1.1 1.2", "11.1.4": "unknown", "12.1.7": "unknown", "": "unknown"} {
		r := run(t, firewall(release, gatewayKey, ikev2, useProfile, strong))
		r.warnings()
		if got := r.versions("PAN-OS admin HTTPS"); got != want {
			t.Errorf("%q: versions = %q, want %q", release, got, want)
		}
		name := "PAN-OS admin HTTPS TLS 1.2"
		if want == "unknown" {
			name = "PAN-OS admin HTTPS TLS"
		}
		r.props(name, map[string]string{"service": "admin-https-tls", "certificate:source": "unknown", "cipher-suites": "unknown",
			"ssl-tls-service-profile:value": "none", "ssl-tls-service-profile:source": "default",
			"certificate:unknown-reason": "without an SSL/TLS service profile, PAN-OS uses a predefined certificate, which the file does not have"})
		if got := r.asset(name).Properties[model.PropKexOptions]; got != "" {
			t.Errorf("%q: options = %q, want none", release, got)
		}
		why := ""
		if want == "unknown" {
			why = "the web interface names no SSL/TLS service profile, and what this release offers then is not documented"
		}
		r.notKnown(name, why)
	}
}

// notKnown checks why the key exchange options of a component are not all
// known; why is "" when nothing is recorded.
func (r *result) notKnown(name, why string) {
	r.Helper()
	if got := r.asset(name).Properties[model.PropKexUnknownReason]; got != why {
		r.Errorf("%s: the options are not known because %q, want %q", name, got, why)
	}
}

// TestTLSMode: the second setting that PAN-OS 11.0 and 11.1 have for the web
// interface takes the place of the profile.
func TestTLSMode(t *testing.T) {
	const mode = "deviceconfig system tls-mode = "
	const upTo13 = useTLS + settings + "min-version = tls1-2" + settings + "max-version = tls1-3"
	profile := useTLS + settings + "min-version = tls1-2" + settings + "max-version = tls1-2"
	for _, tc := range []struct {
		name, release string
		settings      []string
		want          string
		profile       string
		warnings      []string
	}{
		{"only TLS 1.3", "11.0", []string{mode + "tlsv1.3-only"}, "1.3", "", nil},
		{"every version", "11.0", []string{mode + "mixed-mode"}, "1.0 1.1 1.2 1.3", "", nil},
		{"every version, and a profile", "11.0", []string{mode + "mixed-mode", profile}, "1.0 1.1 1.2 1.3", "", nil},
		{"without TLS 1.3", "11.0", []string{mode + "exclude-tlsv1.3"}, "1.0 1.1 1.2", "none", nil},
		{"without TLS 1.3, and a profile", "11.0", []string{mode + "exclude-tlsv1.3", profile}, "1.2", "tls", nil},
		{"without TLS 1.3 on 11.1", "11.1.4", []string{mode + "exclude-tlsv1.3"}, "1.0 1.1 1.2", "none", nil},
		{"without TLS 1.3, and a profile that allows it", "11.1.4", []string{mode + "exclude-tlsv1.3", upTo13}, "1.2", "tls", []string{"tls13-not-available"}},
		{"without TLS 1.3 and without a release", "", []string{mode + "exclude-tlsv1.3"}, "1.0 1.1 1.2", "none", nil},
		{"11.1", "11.1.4", []string{mode + "tlsv1.3-only"}, "1.3", "", nil},
		{"11.1 with a profile", "11.1.4", []string{mode + "tlsv1.3-only", profile}, "unknown", "tls", nil},
		{"without a release, and a profile", "", []string{mode + "mixed-mode", profile}, "unknown", "tls", nil},
		{"without a release", "", []string{mode + "mixed-mode"}, "1.0 1.1 1.2 1.3", "", nil},
		{"a release before the setting", "10.2.9", []string{mode + "tlsv1.3-only"}, "1.0 1.1 1.2", "none", nil},
		{"a release after the setting", "11.2.7", []string{mode + "tlsv1.3-only"}, "unknown", "none", nil},
		{"a release after the setting, and a profile", "12.1.7", []string{mode + "exclude-tlsv1.3", upTo13}, "1.2 1.3", "tls", nil},
		{"not documented", "11.0", []string{mode + "tlsv1.4-only", profile}, "unknown", "", []string{"unknown-token"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall(tc.release, append(tc.settings, "deviceconfig system certificate = web", "shared certificate/web/public-key = "+certificate(t, "vpn-rsa"))...))
			r.warnings(tc.warnings...)
			if got := r.versions("PAN-OS admin HTTPS"); got != tc.want {
				t.Fatalf("versions = %q, want %q", got, tc.want)
			}
			for _, a := range r.inv.Assets {
				if a.Proto == nil || a.Proto.Type != "tls" {
					continue
				}
				if got := a.Properties[prefix+"ssl-tls-service-profile:value"]; got != tc.profile {
					t.Errorf("%s: profile = %q, want %q", a.Name, got, tc.profile)
				}
				if got := a.Properties[prefix+"tls-mode:value"]; got != "" && strings.HasPrefix(tc.name, "a release ") {
					t.Errorf("%s: tls-mode = %q, but this release does not have it", a.Name, got)
				}
			}
		})
	}
	r := run(t, firewall("11.0", mode+"tlsv1.3-only", "deviceconfig system certificate = web", "shared certificate/web/public-key = "+certificate(t, "vpn-rsa")))
	same(t, r.protocols("PAN-OS admin HTTPS"), `
		PAN-OS admin HTTPS TLS 1.3: tls 1.3
		refs: PAN-OS certificate web
		depends on: PAN-OS certificate web`)
}

// TestTLSKeyExchange: the key exchange options of a TLS version.
func TestTLSKeyExchange(t *testing.T) {
	const (
		off      = "the profile turns ECDHE and DHE off, and what TLS 1.3 then does with a client that has no post-quantum group is not documented"
		tls13    = useTLS + settings + "min-version = tls1-3" + settings + "max-version = tls1-3"
		tls12    = useTLS + settings + "min-version = tls1-2" + settings + "max-version = tls1-2"
		hybrid   = pqGroups + "x25519-mlkem768 = yes"
		noECDHE  = settings + "keyxchg-algo-ecdhe = no"
		noDHE    = settings + "keyxchg-algo-dhe = no"
		noRSA    = settings + "keyxchg-algo-rsa = no"
		headTLS3 = "PAN-OS admin HTTPS TLS 1.3: tls 1.3\n"
		headTLS2 = "PAN-OS admin HTTPS TLS 1.2: tls 1.2\n"
	)
	for _, tc := range []struct {
		name, profile, want string
		props               map[string]string
		why                 string // why the options are not all known
	}{
		{"nothing set", tls13, headTLS3 + `
			refs: ECDHE, DHE
			options: ECDHE DHE`, map[string]string{"keyxchg-algo-ecdhe:value": "yes", "keyxchg-algo-ecdhe:source": "default", "keyxchg-algo-rsa:value": ""}, ""},
		{"a hybrid group", tls13 + hybrid, headTLS3 + `
			refs: X25519MLKEM768, ML-KEM-768, X25519, ECDHE, DHE
			options: X25519MLKEM768 ECDHE DHE`, map[string]string{"keyxchg-algo-x25519-mlkem768:value": "yes"}, ""},
		{"only hybrid groups", tls13 + hybrid + pqGroups + "p384-mlkem1024 = yes" + noECDHE + noDHE, headTLS3 + `
			refs: X25519MLKEM768, ML-KEM-768, X25519, SecP384r1MLKEM1024, ML-KEM-1024, ECP-384
			options: X25519MLKEM768 SecP384r1MLKEM1024 unknown`, map[string]string{"keyxchg-algo-ecdhe:value": "no", "keyxchg-algo-ecdhe:source": "configured"}, off},
		{"a group that is off", tls13 + pqGroups + "mlkem768 = no", headTLS3 + `
			refs: ECDHE, DHE
			options: ECDHE DHE`, map[string]string{"keyxchg-algo-mlkem768:value": "no"}, ""},
		{"a group that is not documented", tls13 + pqGroups + "x25519-mlkem2048 = yes", headTLS3 + `
			refs: ECDHE, DHE
			options: unknown ECDHE DHE`, map[string]string{"keyxchg-algo-x25519-mlkem2048:value": "yes"},
			"the profile has the post-quantum group keyxchg-algo-x25519-mlkem2048, or an option for it, that cbom-netscan does not know"},
		{"nothing left", tls13 + noECDHE + noDHE, headTLS3 + `
			options: unknown`, nil, off},
		{"TLS 1.2 has no post-quantum groups", tls12 + hybrid, headTLS2 + `
			refs: ECDHE, DHE
			options: ECDHE DHE`, map[string]string{"keyxchg-algo-x25519-mlkem768:value": "", "keyxchg-algo-rsa:value": "yes", "keyxchg-algo-rsa:source": "default"}, ""},
		{"TLS 1.2 without RSA and DHE", tls12 + noRSA + noDHE, headTLS2 + `
			refs: ECDHE
			options: ECDHE`, map[string]string{"keyxchg-algo-rsa:value": "no", "keyxchg-algo-rsa:source": "configured"}, ""},
		{"TLS 1.2 with RSA only", tls12 + noECDHE + noDHE, headTLS2, map[string]string{"keyxchg-algo-rsa:value": "yes"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall("12.1.8", tc.profile))
			same(t, r.protocols("PAN-OS admin HTTPS"), tc.want)
			r.warnings()
			name, _, _ := strings.Cut(tc.want, ":")
			r.props(name, tc.props)
			r.notKnown(name, tc.why)
		})
	}
}

// TestGroupsByRelease: each service has the post-quantum groups of its profile
// from another release. The options before that do not have them, and when the
// file does not say the exact release, they are not all known.
func TestGroupsByRelease(t *testing.T) {
	const (
		web, gateway, portal = "PAN-OS admin HTTPS", "PAN-OS GlobalProtect gateway g", "PAN-OS Authentication Portal"
		yes, no, maybe       = "X25519MLKEM768 ECDHE DHE", "ECDHE DHE", "unknown ECDHE DHE"
	)
	use := map[string]string{web: useTLS, gateway: "vsys/vsys1/global-protect global-protect-gateway/g/ssl-tls-service-profile = tls",
		portal: "vsys/vsys1/captive-portal ssl-tls-service-profile = tls"}
	from := map[string]string{web: "the web interface has them only from PAN-OS 12.1.2", gateway: "GlobalProtect has them only from PAN-OS 12.1.8"}
	for _, tc := range []struct{ service, release, want string }{
		{web, "11.2.7", no}, {web, "12.1.1-h2", no}, {web, "12.1.2", yes}, {web, "12.1.2-h1", yes}, {web, "12.2.0", yes},
		{web, "12.1", yes}, {web, "", yes}, // the setting came with them
		{gateway, "11.1.4", no}, {gateway, "12.1.7-h3", no}, {gateway, "12.1.8", yes}, {gateway, "12.2.0", yes}, {gateway, "12.2", yes},
		{gateway, "12.1", maybe}, {gateway, "", maybe},
		{portal, "12.2.0", yes}, {portal, "12.2", yes}, {portal, "", maybe},
	} {
		r := run(t, firewall(tc.release, use[tc.service], settings+"min-version = tls1-2", settings+"max-version = tls1-3", pqGroups+"x25519-mlkem768 = yes", pqGroups+"mlkem768 = no"))
		name := tc.service + " TLS 1.3"
		if got := r.asset(name).Properties[model.PropKexOptions]; got != tc.want {
			t.Errorf("%s, %q: options = %q, want %q", name, tc.release, got, tc.want)
		}
		left, warnings := "", []string(nil)
		if tc.want == no {
			left = "post-quantum groups, because " + from[tc.service]
		}
		if tc.want != yes {
			warnings = []string{"pq-groups-not-available"}
		}
		r.warnings(warnings...)
		r.props(name, map[string]string{"post-quantum-cryptography:left-out": left, "keyxchg-algo-x25519-mlkem768:value": "yes"})
		r.props(tc.service+" TLS 1.2", map[string]string{"post-quantum-cryptography:left-out": "", "keyxchg-algo-x25519-mlkem768:value": ""})
		if got := r.has("X25519MLKEM768"); got != (tc.want == yes) {
			t.Errorf("%s, %q: the group is a component: %v", name, tc.release, got)
		}
	}
	r := run(t, firewall("12.1", use[gateway], settings+"min-version = tls1-3", pqGroups+"x25519-mlkem768 = yes"))
	r.notKnown(gateway+" TLS 1.3", "the profile turns on post-quantum groups, which GlobalProtect has from PAN-OS 12.1.8, and the file does not name its release exactly")
	// Groups that are off need no release.
	r = run(t, firewall("12.1.4", use[gateway], settings+"min-version = tls1-3", pqGroups+"x25519-mlkem768 = no"))
	r.warnings()
	r.props(gateway+" TLS 1.3", map[string]string{"post-quantum-cryptography:left-out": "", "keyxchg-algo-x25519-mlkem768:value": "no"})
}

// TestTLSAlgorithms: a cipher or hash that a profile turns on by name is
// recorded for the versions that can use it.
func TestTLSAlgorithms(t *testing.T) {
	r := run(t, firewall("11.1.4", useTLS, settings+"min-version = tls1-1", settings+"max-version = tls1-3",
		settings+"enc-algo-3des = yes", settings+"enc-algo-rc4 = no", settings+"enc-algo-aes-256-gcm = yes", settings+"auth-algo-sha1 = yes", settings+"auth-algo-sha384 = yes"))
	r.warnings()
	same(t, r.protocols("PAN-OS admin HTTPS"), `
		PAN-OS admin HTTPS TLS 1.1: tls 1.1
		refs: 3DES-CBC, HMAC-SHA1, ECDHE, DHE
		options: ECDHE DHE
		PAN-OS admin HTTPS TLS 1.2: tls 1.2
		refs: 3DES-CBC, AES-256-GCM, HMAC-SHA1, HMAC-SHA384, ECDHE, DHE
		options: ECDHE DHE
		PAN-OS admin HTTPS TLS 1.3: tls 1.3
		refs: AES-256-GCM, ECDHE, DHE
		options: ECDHE DHE`)
	r.props("PAN-OS admin HTTPS TLS 1.2", map[string]string{"enc-algo-3des:value": "yes", "enc-algo-rc4:value": "no", "cipher-suites": "unknown"})
	r.props("PAN-OS admin HTTPS TLS 1.3", map[string]string{"enc-algo-3des:value": "", "enc-algo-rc4:value": "", "cipher-suites": "unknown"})
}

// TestGlobalProtect: portals and gateways, each with its own profile or a
// shared one.
func TestGlobalProtect(t *testing.T) {
	const own = "vsys/vsys1/ssl-tls-service-profile/tls/protocol-settings "
	r := run(t, firewall("12.1.8",
		"vsys/vsys1/global-protect global-protect-portal/p/portal-config ssl-tls-service-profile = tls",
		"vsys/vsys1/global-protect global-protect-gateway/g/ssl-tls-service-profile = common",
		"vsys/vsys1/global-protect global-protect-gateway/none/remote-user-tunnel = tunnel.1",
		"vsys/vsys1/global-protect global-protect-gateway/lost/ssl-tls-service-profile = missing",
		own+"min-version = tls1-2", own+"max-version = tls1-2",
		"vsys/vsys1/ssl-tls-service-profile/tls/certificate = web",
		"vsys/vsys1/certificate/web/public-key = "+certificate(t, "gw-ecdsa"),
		"shared certificate/web/public-key = "+certificate(t, "vpn-rsa"),
		"shared ssl-tls-service-profile/common/certificate = web",
		"shared ssl-tls-service-profile/common/protocol-settings min-version = tls1-3",
		settings+"min-version = tls1-0", // a shared profile with the name of the vsys's own
	))
	r.warnings("unknown-profile")
	for name, want := range map[string]string{
		"PAN-OS GlobalProtect portal p": "1.2", "PAN-OS GlobalProtect gateway g": "1.3",
		"PAN-OS GlobalProtect gateway none": "unknown", "PAN-OS GlobalProtect gateway lost": "unknown",
	} {
		if got := r.versions(name); got != want {
			t.Errorf("%s: versions = %q, want %q", name, got, want)
		}
	}
	// Without a profile it is not documented that GlobalProtect has none.
	r.props("PAN-OS GlobalProtect gateway none TLS", map[string]string{"ssl-tls-service-profile:source": "", "defaults-table": ""})
	for name, want := range map[string]string{
		"PAN-OS GlobalProtect portal p TLS 1.2": "1", "PAN-OS GlobalProtect gateway g TLS 1.3": "2",
	} {
		a := r.asset(name)
		if a.Properties[prefix+"service"] != "globalprotect-tls" {
			t.Errorf("%s: service = %q", name, a.Properties[prefix+"service"])
		}
		// The certificate web of the vsys is an ECDSA one, the shared one RSA.
		public := r.asset(r.names(r.asset(r.names(a.DependsOn...)).Cert.SubjectPublicKeyRef))
		key := map[string]string{"1": "ECDSA-P256", "2": "RSA-2048"}[want]
		if got := r.names(public.Mat.AlgorithmRef); got != key {
			t.Errorf("%s: the certificate has a key for %s, want %s", name, got, key)
		}
	}
}

// TestGlobalProtectVersions: it has TLS 1.3 from PAN-OS 11.1.
func TestGlobalProtectVersions(t *testing.T) {
	const use = "vsys/vsys1/global-protect global-protect-gateway/g/ssl-tls-service-profile = tls" + settings + "min-version = tls1-2" + settings + "max-version = "
	for _, tc := range []struct{ release, max, want, warning string }{
		{"11.0", "tls1-3", "1.2", "tls13-not-available"}, {"11.0", "max", "1.2", ""},
		{"11.1.0", "tls1-3", "1.2 1.3", ""}, {"11.1.0", "max", "1.2 1.3", ""},
	} {
		r := run(t, firewall(tc.release, use+tc.max))
		r.warnings(strings.Fields(tc.warning)...)
		if got := r.versions("PAN-OS GlobalProtect"); got != tc.want {
			t.Errorf("%s, %s: versions = %q, want %q", tc.release, tc.max, got, tc.want)
		}
	}
}

// TestAuthenticationPortal: it has TLS 1.3 from PAN-OS 12.2, with a profile and
// without.
func TestAuthenticationPortal(t *testing.T) {
	const portal = "vsys/vsys1/captive-portal "
	const profile = portal + "ssl-tls-service-profile = tls" + settings + "min-version = tls1-2" + settings + "max-version = "
	const only13 = portal + "ssl-tls-service-profile = tls" + settings + "min-version = tls1-3"
	for _, tc := range []struct {
		name, release string
		settings      []string
		want          string
		disabled      string
		warnings      []string
	}{
		{"not configured", "12.1.7", nil, "", "", nil},
		{"on is the default", "12.1.7", []string{portal + "timer = 60"}, "1.2", "", nil},
		{"on, 12.1", "12.1.7", []string{portal + "enable-captive-portal = yes"}, "1.2", "", nil},
		{"on, 12.2", "12.2.3", []string{portal + "enable-captive-portal = yes"}, "1.2 1.3", "", nil},
		{"on, without a release", "", []string{portal + "enable-captive-portal = yes"}, "unknown", "", nil},
		{"the newest version, 11.2", "11.2.7", []string{profile + "max"}, "1.2", "", nil},
		{"the newest version, 12.2", "12.2.0", []string{profile + "max"}, "1.2 1.3", "", nil},
		{"the newest version, without a release", "", []string{profile + "max"}, "1.2", "", []string{"tls-max-version-unknown"}},
		{"up to TLS 1.3, 12.1", "12.1.11", []string{profile + "tls1-3"}, "1.2", "", []string{"tls13-not-available"}},
		{"up to TLS 1.3, 12.2", "12.2.0", []string{profile + "tls1-3"}, "1.2 1.3", "", nil},
		{"up to TLS 1.3, without a release", "", []string{profile + "tls1-3"}, "1.2 1.3", "", nil},
		{"only TLS 1.3, 12.1", "12.1.11", []string{only13}, "unknown", "", []string{"tls13-not-available"}},
		{"only TLS 1.3, 12.2", "12.2.0", []string{only13}, "1.3", "", nil},
		{"off", "12.1.7", []string{portal + "enable-captive-portal = no"}, "", "Authentication Portal", []string{"disabled-not-inventoried"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall(tc.release, append(tc.settings, gatewayKey, ikev2, useProfile, strong)...))
			r.warnings(tc.warnings...)
			if got := r.versions("PAN-OS Authentication Portal"); got != tc.want {
				t.Errorf("versions = %q, want %q", got, tc.want)
			}
			if got := r.meta[prefix+"disabled"]; got != tc.disabled {
				t.Errorf("disabled = %q, want %q", got, tc.disabled)
			}
		})
	}
}

// TestPortalWithoutProfile: it uses a certificate that the file does not have,
// and what its TLS 1.3 offers is not documented.
func TestPortalWithoutProfile(t *testing.T) {
	r := run(t, firewall("12.2.0", "vsys/vsys1/captive-portal enable-captive-portal = yes"))
	for version, why := range map[string]string{"1.2": "", "1.3": "without an SSL/TLS service profile, what TLS 1.3 offers is not documented"} {
		name := "PAN-OS Authentication Portal TLS " + version
		r.props(name, map[string]string{"service": "auth-portal-tls", "certificate:source": "unknown",
			"ssl-tls-service-profile:value": "none", "ssl-tls-service-profile:source": "default",
			"certificate:unknown-reason": "without an SSL/TLS service profile, PAN-OS uses its local default certificate, which the file does not have"})
		r.notKnown(name, why)
	}
}

// TestManagementServicesOff: a management service that is off on the management
// interface can still be on for another interface.
func TestManagementServicesOff(t *testing.T) {
	off := []string{"deviceconfig system service disable-https = yes", "deviceconfig system service disable-ssh = yes", gatewayKey, ikev2, useProfile, strong}
	r := run(t, firewall("12.1.7", off...))
	r.warnings("disabled-not-inventoried")
	if got := r.protocols("PAN-OS admin"); got != "" {
		t.Errorf("services that are off are in the inventory:\n%s", got)
	}
	if got := r.meta[prefix+"disabled"]; got != "admin HTTPS, admin SSH" {
		t.Errorf("disabled = %q", got)
	}
	const profile = "network profiles interface-management-profile/inside/"
	r = run(t, firewall("12.1.7", append(off, profile+"https = yes", profile+"ssh = no")...))
	if !r.has("PAN-OS admin HTTPS TLS") || r.has("PAN-OS admin SSH") {
		t.Error("want HTTPS, which an interface management profile turns on, and no SSH")
	}
}
