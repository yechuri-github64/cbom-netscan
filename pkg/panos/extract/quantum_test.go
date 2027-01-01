// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract_test

import "testing"

const (
	mlkem   = "\nnetwork ike crypto-profiles ike-crypto-profiles/p/ake ake-1 = [ ml-kem-768 ml-kem-1024 ]"
	kyber   = "\nnetwork ike crypto-profiles ike-crypto-profiles/p/ake ake-1 = [ kyber-768 ]"
	kemMode = "network ike gateway/gw/protocol ikev2 pq-kem negotiation-mode = "
	version = "network ike gateway/gw/protocol version = "
)

// TestRounds: additional key exchanges count when the profile has them, the
// gateway turns them on, and IKE is version 2. A peer may leave them out,
// unless PAN-OS 11.2 is told to insist.
func TestRounds(t *testing.T) {
	const (
		key  = "PAN-OS IKE gateway gw pre-shared key"
		head = `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-GCM
			prf: PRF-HMAC-SHA384
			ke: ECP-384`
		tail = `
			auth: ` + key + `
			options: ECP-384`
		peer     = "\npeer: psk (" + key + ")"
		off      = head + tail + peer
		used     = head + ", ML-KEM-768, ML-KEM-1024" + tail
		optional = used + "\nround 1: ML-KEM-768 ML-KEM-1024 none" + peer
	)
	for _, tc := range []struct {
		name, release string
		settings      []string
		want          string
		props         map[string]string
		warnings      []string
	}{
		{"on", "12.1.7", []string{ikev2, kemOn, strong + mlkem}, optional,
			map[string]string{"ake-1:value": "ml-kem-768 ml-kem-1024", "ake:used": "yes", "pq-kem-enable:source": "configured",
				"ake:optional-reason": "PAN-OS falls back when the peer does not support RFC 9242 and RFC 9370"}, nil},
		{"the version is the default", "12.1.7", []string{kemOn, strong + mlkem}, optional, map[string]string{"version:source": "default"}, nil},
		{"the gateway does not turn them on", "12.1.7", []string{ikev2, strong + mlkem}, off,
			map[string]string{"ake-1:value": "ml-kem-768 ml-kem-1024", "ake:used": "no", "ake:used-reason": "pq-kem is not enabled on the gateway",
				"pq-kem-enable:value": "no", "pq-kem-enable:source": "default"}, []string{"ake-not-enabled"}},
		{"the gateway turns them off", "12.1.7", []string{ikev2, strong + mlkem, "network ike gateway/gw/protocol ikev2 pq-kem enable = no"}, off,
			map[string]string{"ake:used": "no", "pq-kem-enable:source": "configured"}, []string{"ake-not-enabled"}},
		{"the profile turns them off", "12.1.7", []string{ikev2, kemOn, strong + mlkem, "network ike crypto-profiles ike-crypto-profiles/p/ake enabled = no"}, off,
			map[string]string{"ake:used": "no", "ake:used-reason": "ake is not enabled in the profile", "ake-enabled:value": "no"}, nil},
		{"the profile turns them on", "12.1.7", []string{ikev2, kemOn, strong + mlkem, "network ike crypto-profiles ike-crypto-profiles/p/ake enabled = yes"}, optional,
			map[string]string{"ake:used": "yes", "ake-enabled:value": "yes"}, nil},
		{"turned on without any", "12.1.7", []string{ikev2, kemOn, strong}, off, map[string]string{"ake:used": "", "pq-kem-enable:value": "yes"}, nil},
		{"11.2 without a mode", "11.2.7", []string{ikev2, kemOn, strong + kyber},
			head + ", KYBER-768" + tail + "\nround 1: KYBER-768 none" + peer, map[string]string{"pq-kem-negotiation-mode:value": ""}, nil},
		{"11.2, preferred", "11.2.7", []string{ikev2, kemOn, kemMode + "preferred", strong + kyber},
			head + ", KYBER-768" + tail + "\nround 1: KYBER-768 none" + peer,
			map[string]string{"pq-kem-negotiation-mode:value": "preferred", "ake:optional-reason": "pq-kem negotiation-mode is preferred"}, nil},
		{"11.2, mandatory", "11.2.7", []string{ikev2, kemOn, kemMode + "mandatory", strong + kyber},
			head + ", KYBER-768" + tail + "\nround 1: KYBER-768" + peer,
			map[string]string{"pq-kem-negotiation-mode:value": "mandatory", "ake:optional-reason": ""}, nil},
		{"11.2, mandatory, with a round that may be skipped", "11.2.7", []string{ikev2, kemOn, kemMode + "mandatory", strong,
			"network ike crypto-profiles ike-crypto-profiles/p/ake ake-1 = [ kyber-768 none ]"},
			head + ", KYBER-768" + tail + "\nround 1: KYBER-768 none" + peer, nil, nil},
		{"12.1 no longer has the mode", "12.1.7", []string{ikev2, kemOn, kemMode + "mandatory", strong + mlkem}, optional,
			map[string]string{"ake:optional-reason": "PAN-OS falls back when the peer does not support RFC 9242 and RFC 9370"}, nil},
		{"mandatory, without a release", "", []string{ikev2, kemOn, kemMode + "mandatory", strong + mlkem}, optional,
			map[string]string{"ake:optional-reason": "only PAN-OS 11.2 has pq-kem negotiation-mode mandatory, and the file does not say its release"}, nil},
		{"several rounds", "12.1.7", []string{ikev2, kemOn, strong,
			"network ike crypto-profiles ike-crypto-profiles/p/ake ake-1 = [ ml-kem-512 ]",
			"network ike crypto-profiles ike-crypto-profiles/p/ake ake-3 = [ hqc-256 none ]",
			"network ike crypto-profiles ike-crypto-profiles/p/ake ake-7 = [ group21 ]"},
			head + ", ML-KEM-512, HQC-256, ECP-521" + tail + "\nround 1: ML-KEM-512 none\nround 3: HQC-256 none\nround 7: ECP-521 none" + peer, nil, nil},
		{"a method that is not documented", "12.1.7", []string{ikev2, kemOn, strong, "network ike crypto-profiles ike-crypto-profiles/p/ake ake-1 = [ ml-kem-2048 ]"},
			head + tail + "\nround 1: unknown none" + peer, nil, []string{"unknown-token"}},
		{"a switch that is not documented", "12.1.7", []string{ikev2, strong + mlkem, "network ike gateway/gw/protocol ikev2 pq-kem enable = maybe"},
			head + tail + "\nround 1: unknown" + peer, map[string]string{"ake:used": "unknown"}, []string{"unknown-token", "ake-applies-unknown"}},
		{"a switch of the profile that is not documented", "12.1.7", []string{ikev2, kemOn, strong + mlkem, "network ike crypto-profiles ike-crypto-profiles/p/ake enabled = maybe"},
			head + tail + "\nround 1: unknown" + peer, map[string]string{"ake:used": "unknown"}, []string{"unknown-token", "ake-applies-unknown"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall(tc.release, append([]string{gatewayKey, useProfile}, tc.settings...)...))
			same(t, r.protocols("PAN-OS IKE"), tc.want)
			r.props("PAN-OS IKE gateway gw", tc.props)
			r.warnings(tc.warnings...)
		})
	}
}

// TestRoundsNeedIKEv2: IKEv1 has no additional key exchanges.
func TestRoundsNeedIKEv2(t *testing.T) {
	const gw = "PAN-OS IKE gateway gw"
	cbc := ikeProfile("aes-256-cbc", "sha256", "group20") + mlkem
	useV1 := "network ike gateway/gw/protocol ikev1 ike-crypto-profile = p"

	t.Run("IKEv1", func(t *testing.T) {
		r := run(t, firewall("12.1.7", gatewayKey, ikev1, useV1, kemOn, cbc))
		r.warnings("ake-not-ikev2")
		r.props(gw, map[string]string{"ake-1:value": "ml-kem-768 ml-kem-1024", "ake:used": "no", "ake:used-reason": "they need IKEv2, and this is IKEv1", "pq-kem-enable:value": ""})
		if r.has("ML-KEM-768") {
			t.Error("ML-KEM-768 is in the inventory, although nothing uses it")
		}
	})
	t.Run("IKEv1, not turned on", func(t *testing.T) {
		run(t, firewall("12.1.7", gatewayKey, ikev1, useV1, cbc)).warnings()
	})
	t.Run("fallback to IKEv1", func(t *testing.T) {
		r := run(t, firewall("12.1.7", gatewayKey, version+"ikev2-preferred", useV1, useProfile, kemOn, cbc))
		r.warnings() // that the fallback has none is expected
		same(t, r.protocols(gw), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-CBC
			integ: HMAC-SHA256
			prf: PRF-HMAC-SHA256
			ke: ECP-384, ML-KEM-768, ML-KEM-1024
			auth: PAN-OS IKE gateway gw pre-shared key
			options: ECP-384
			round 1: ML-KEM-768 ML-KEM-1024 none
			peer: psk (PAN-OS IKE gateway gw pre-shared key)
			PAN-OS IKE gateway gw (IKEv1 fallback): ike 1
			refs: AES-256-CBC, HMAC-SHA256, PRF-HMAC-SHA256, ECP-384, PAN-OS IKE gateway gw pre-shared key
			options: ECP-384
			peer: psk (PAN-OS IKE gateway gw pre-shared key)`)
	})
	t.Run("version not known", func(t *testing.T) {
		r := run(t, firewall("", gatewayKey, useV1, useProfile, kemOn, cbc))
		r.warnings("ake-applies-unknown")
		if got := r.asset(gw).Properties["cbom-netscan:kex:additional-1"]; got != "unknown" {
			t.Errorf("round 1 = %q, want unknown", got)
		}
	})
	t.Run("version not known, but the profile turns them off", func(t *testing.T) {
		r := run(t, firewall("", gatewayKey, useV1, useProfile, kemOn, cbc, "network ike crypto-profiles ike-crypto-profiles/p/ake enabled = no"))
		r.warnings()
		r.props(gw, map[string]string{"ake:used": "no", "ake:used-reason": "ake is not enabled in the profile"})
	})
}

// TestKEMAsGroup: from PAN-OS 12.1, ML-KEM can also stand among the DH groups.
// It needs IKEv2, and pq-kem: what happens while that is off is not documented.
func TestKEMAsGroup(t *testing.T) {
	const gw = "PAN-OS IKE gateway gw"
	const (
		needIKEv2 = "post-quantum methods, because they need IKEv2, and this is IKEv1"
		groups    = "groups 15, 16 and 21, because they need IKEv2"
		only      = "dh-group has only options that it cannot use: "
	)
	useV1 := "network ike gateway/gw/protocol ikev1 ike-crypto-profile = p"
	for _, tc := range []struct {
		name     string
		settings []string
		groups   string
		options  string
		leftOut  string
		unknown  string
	}{
		{"on", []string{ikev2, kemOn}, "ml-kem-1024 group20", "ML-KEM-1024 ECP-384", "", ""},
		{"off", []string{ikev2}, "ml-kem-1024 group20", "unknown ECP-384", "",
			"whether the post-quantum methods in dh-group are used is not known: pq-kem is not enabled on the gateway"},
		{"IKEv1", []string{ikev1}, "ml-kem-1024 group20 ml-kem-768", "ECP-384", needIKEv2, ""},
		{"IKEv1, classical groups that need IKEv2", []string{ikev1}, "ml-kem-1024 group21 group20 group16", "ECP-384", needIKEv2 + "; " + groups, ""},
		{"IKEv1, nothing it can use", []string{ikev1}, "ml-kem-1024", "", needIKEv2, only + needIKEv2},
		{"IKEv1, only groups that need IKEv2", []string{ikev1}, "group21", "", groups, only + groups},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall("12.1.7", append(tc.settings, gatewayKey, useV1, useProfile, ikeProfile("aes-256-cbc", "sha256", tc.groups))...))
			r.warnings()
			if got := r.asset(gw).Properties["cbom-netscan:kex:options"]; got != tc.options {
				t.Errorf("options = %q, want %q", got, tc.options)
			}
			if got := r.asset(gw).Properties["cbom-netscan:kex:unknown-reason"]; got != tc.unknown {
				t.Errorf("reason = %q, want %q", got, tc.unknown)
			}
			r.props(gw, map[string]string{"dh-group:value": tc.groups, "dh-group:left-out": tc.leftOut})
		})
	}
	// Which hash non-auth then stands for is documented for no such method.
	r := run(t, firewall("12.1.7", gatewayKey, ikev2, kemOn, useProfile, ikeProfile("aes-256-gcm", "non-auth", "ml-kem-1024 group20 ml-kem-768")))
	r.props(gw, map[string]string{"prf:source": "unknown",
		"prf:unknown-reason": "with non-auth, its hash comes from the DH group, and is not documented for ml-kem-1024, ml-kem-768"})
}

// TestPPK: a post-quantum preshared key counts when pq-ppk is on, a key is
// activated, and IKE is version 2.
func TestPPK(t *testing.T) {
	const (
		gw        = "PAN-OS IKE gateway gw"
		ppk       = "network ike gateway/gw/protocol ikev2 pq-ppk "
		on        = ppk + "enabled = yes"
		mandatory = ppk + "negotiation-mode = mandatory"
		one       = ppk + "keys/one/key = " + encrypted
		two       = ppk + "keys/two/key = " + encrypted
		oneOff    = ppk + "keys/one/enabled = no"
		nameOne   = gw + " post-quantum preshared key one"
		nameTwo   = gw + " post-quantum preshared key two"
	)
	for _, tc := range []struct {
		name, release string
		settings      []string
		ppk, depends  string
		props         map[string]string
		warnings      []string
	}{
		{"preferred is the default", "11.1.4", []string{ikev2, on, one}, "optional", nameOne,
			map[string]string{"pq-ppk-enabled:value": "yes", "pq-ppk-negotiation-mode:value": "preferred", "pq-ppk-negotiation-mode:source": "default", "pq-ppk-key": "present"}, nil},
		{"preferred", "11.1.4", []string{ikev2, on, one, ppk + "negotiation-mode = preferred"}, "optional", nameOne,
			map[string]string{"pq-ppk-negotiation-mode:source": "configured"}, nil},
		{"mandatory", "11.1.4", []string{ikev2, on, mandatory, one, two}, "required", nameOne + ", " + nameTwo,
			map[string]string{"pq-ppk-negotiation-mode:value": "mandatory", "pq-ppk-negotiation-mode:source": "configured"}, nil},
		{"one key is not activated", "11.1.4", []string{ikev2, on, mandatory, one, oneOff, two}, "required", nameTwo, nil, nil},
		{"no key is activated", "11.1.4", []string{ikev2, on, mandatory, one, oneOff}, "", "", map[string]string{"pq-ppk-key": "absent"}, []string{"ppk-without-key"}},
		{"no key", "11.1.4", []string{ikev2, on, mandatory}, "", "", map[string]string{"pq-ppk-key": "absent"}, []string{"ppk-without-key"}},
		{"not enabled", "11.1.4", []string{ikev2, mandatory, one}, "", "",
			map[string]string{"pq-ppk-enabled:value": "no", "pq-ppk-enabled:source": "default", "pq-ppk-negotiation-mode:value": "", "pq-ppk-key": ""}, nil},
		{"10.2 does not have it", "10.2.9", []string{ikev2}, "", "", map[string]string{"pq-ppk-enabled:source": ""}, nil},
		{"IKEv1", "11.1.4", []string{ikev1, on, mandatory, one}, "", "",
			map[string]string{"pq-ppk-enabled:value": "", "pq-ppk:left-out": "it needs IKEv2, and this is IKEv1"}, []string{"ppk-not-ikev2"}},
		{"version not known", "", []string{on, mandatory, one}, "unknown", nameOne, nil, nil},
		{"a mode that is not documented", "11.1.4", []string{ikev2, on, one, ppk + "negotiation-mode = always"}, "unknown", nameOne, nil, []string{"unknown-token"}},
		{"a switch that is not documented", "11.1.4", []string{ikev2, one, ppk + "enabled = maybe"}, "unknown", "", nil, []string{"unknown-token"}},
		{"a key's switch that is not documented", "11.1.4", []string{ikev2, on, mandatory, one, ppk + "keys/one/enabled = maybe"}, "unknown", "",
			map[string]string{"pq-ppk-key": "present"}, []string{"unknown-token"}},
		{"a key's switch that is not documented, and another key", "11.1.4", []string{ikev2, on, mandatory, one, ppk + "keys/one/enabled = maybe", two}, "required", nameTwo,
			nil, []string{"unknown-token"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useV1 := "network ike gateway/gw/protocol ikev1 ike-crypto-profile = p"
			r := run(t, firewall(tc.release, append(tc.settings, gatewayKey, useV1, useProfile, ikeProfile("aes-256-cbc", "sha256", "group20"))...))
			r.warnings(tc.warnings...)
			a := r.asset(gw)
			if got := a.Properties["cbom-netscan:kex:ppk"]; got != tc.ppk {
				t.Errorf("ppk = %q, want %q", got, tc.ppk)
			}
			if got := r.names(a.DependsOn...); got != tc.depends {
				t.Errorf("depends on %q, want %q", got, tc.depends)
			}
			r.props(gw, tc.props)
		})
	}
}

// TestQuantumKeyDistribution: pq-qkd is not read, so it is only named.
func TestQuantumKeyDistribution(t *testing.T) {
	const qkd = "network ike gateway/gw/protocol ikev2 pq-qkd enable = "
	run(t, firewall("12.1.7", gatewayKey, ikev2, useProfile, strong, qkd+"yes")).warnings("qkd-not-assessed")
	run(t, firewall("12.1.7", gatewayKey, ikev2, useProfile, strong, qkd+"no")).warnings()
}
