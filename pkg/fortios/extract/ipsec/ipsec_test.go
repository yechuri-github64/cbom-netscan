// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package ipsec_test

// Synthetic test fixtures below are dedicated to the public domain (CC0-1.0).

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/certs"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/ipsec"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/tree"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

const (
	hdr767 = "#config-version=FGVMH6-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\n"
	hdr765 = "#config-version=FGVMH6-7.6.5-FW-build3500-260101:opmode=0:vdom=0:user=admin\n"
	hdr764 = "#config-version=FGVMH6-7.6.4-FW-build3400-251001:opmode=0:vdom=0:user=admin\n"
	hdr748 = "#config-version=FGVMH6-7.4.8-FW-build2795-250523:opmode=0:vdom=0:user=admin\n"

	p1 = "FortiOS IPsec phase1-interface "
	p2 = "FortiOS IPsec phase2-interface "
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func extract(t *testing.T, cfg string) *model.Inventory {
	t.Helper()
	tr, err := tree.Parse(strings.NewReader(cfg))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	inv := model.NewInventory()
	// Certificates too, so signature tunnels' references resolve by name.
	certs.Extract(tr, "fw.conf", inv, time.Time{})
	ipsec.Extract(tr, "fw.conf", inv)
	return inv
}

// pemFile reads a synthetic test certificate from the certs package.
func pemFile(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../certs/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

func find(t *testing.T, inv *model.Inventory, name string) *model.Asset {
	t.Helper()
	for _, a := range inv.Assets {
		if a.Name == name {
			return a
		}
	}
	var have []string
	for _, a := range inv.Assets {
		have = append(have, a.Name)
	}
	t.Fatalf("no component %q; have %q", name, have)
	return nil
}

// names maps bom-refs to component names, for readable comparisons.
func names(inv *model.Inventory, ids []string) []string {
	byID := map[string]string{}
	for _, a := range inv.Assets {
		byID[a.ID] = a.Name
	}
	out := []string{}
	for _, id := range ids {
		out = append(out, byID[id])
	}
	return out
}

func eq(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s = %q, want %q", what, got, want)
	}
}

func prop(t *testing.T, a *model.Asset, key, want string) {
	t.Helper()
	if got, ok := a.Properties["cbom-netscan:fortios:"+key]; !ok || got != want {
		t.Errorf("%s: %s = %q (present %v), want %q", a.Name, key, got, ok, want)
	}
}

func propHas(t *testing.T, a *model.Asset, key, sub string) {
	t.Helper()
	if got := a.Properties["cbom-netscan:fortios:"+key]; !strings.Contains(got, sub) {
		t.Errorf("%s: %s = %q, want it to contain %q", a.Name, key, got, sub)
	}
}

func warnCodes(inv *model.Inventory) []string {
	out := []string{}
	for _, w := range inv.Warnings {
		out = append(out, w.Code)
	}
	return out
}

func occurrences(a *model.Asset) []string {
	var out []string
	for _, ev := range a.Evidence {
		out = append(out, fmt.Sprintf("%d %s", ev.Line, ev.Context))
	}
	return out
}

func TestExtract(t *testing.T) {
	cases := []struct {
		name  string
		cfg   string
		check func(t *testing.T, inv *model.Inventory)
	}{
		{
			name: "fixture_tunnels",
			cfg:  fixture(t, "ipsec-7.6.conf"),
			check: func(t *testing.T, inv *model.Inventory) {
				hq := find(t, inv, p1+"hq-ikev2")
				if hq.Proto.Version != "2" || len(hq.Proto.Refs) != 0 {
					t.Errorf("hq-ikev2: version %q, refs %v; want IKEv2 transform slots only", hq.Proto.Version, hq.Proto.Refs)
				}
				eq(t, "hq encr", names(inv, hq.Proto.IKEEncr), []string{"AES-256-GCM", "AES-256-CBC"})
				eq(t, "hq prf", names(inv, hq.Proto.IKEPRF), []string{"PRF-HMAC-SHA384", "PRF-HMAC-SHA256"})
				eq(t, "hq integ", names(inv, hq.Proto.IKEInteg), []string{"HMAC-SHA256"})
				eq(t, "hq ke", names(inv, hq.Proto.IKEKE), []string{"ECP-384", "ECP-521"})
				eq(t, "hq auth", names(inv, hq.Proto.IKEAuth), []string{p1 + "hq-ikev2 pre-shared key"})
				prop(t, hq, "dhgrp:source", "configured")
				prop(t, hq, "ppk:source", "default")
				prop(t, hq, "ppk:value", "disable")
				prop(t, hq, "view", "configured")
				prop(t, find(t, inv, p2+"hq-p2"), "view", "configured")
				prop(t, hq, "dhgrp:line", "36")
				prop(t, find(t, inv, p1+"hq-ikev2 pre-shared key"), "psksecret:form", "ENC")

				br := find(t, inv, p1+"branch-ikev1")
				if br.Proto.Version != "1" || len(br.Proto.IKEEncr) != 0 {
					t.Errorf("branch-ikev1: version %q, encr %v; want IKEv1 using cryptoRefArray", br.Proto.Version, br.Proto.IKEEncr)
				}
				prop(t, br, "ike-version:source", "default")
				prop(t, br, "dhgrp:source", "default")
				prop(t, br, "dhgrp:value", "20")
				prop(t, br, "defaults-table", "7.6")
				propHas(t, br, "dhgrp:default-note", "20 and 21")
				propHas(t, br, "dhgrp:default-source", "7.6.7")
				eq(t, "branch refs", names(inv, br.Proto.Refs), []string{
					"AES-128-CBC", "3DES-CBC", "HMAC-SHA1", "PRF-HMAC-SHA1", "ECP-384", p1 + "branch-ikev1 pre-shared key",
				})
				prop(t, find(t, inv, p1+"branch-ikev1 pre-shared key"), "psksecret:form", "plaintext")

				pq := find(t, inv, p1+"pqc-ikev2")
				eq(t, "pqc ke", names(inv, pq.Proto.IKEKE), []string{"ECP-521", "ML-KEM-768", "KYBER-768", "HQC-192"})
				prop(t, pq, "addke1:value", "ml-kem-768")
				prop(t, pq, "addke2:value", "kyber768 hqc192")
				prop(t, pq, "signature-hash-alg:source", "default")
				prop(t, pq, "signature-hash-alg:value", "sha2-512")
				prop(t, pq, "certificate:value", "lab-vpn-cert")
				// M2: the signature tunnel authenticates with the certificate's
				// RSA-2048 key and depends on the certificate.
				eq(t, "pqc auth", names(inv, pq.Proto.IKEAuth), []string{"RSA-2048"})
				eq(t, "pqc dependsOn", names(inv, pq.DependsOn), []string{"FortiOS certificate local lab-vpn-cert"})

				mlkem := find(t, inv, "ML-KEM-768")
				if mlkem.Alg.Primitive != "kem" || mlkem.Alg.NISTQuantumLevel == nil || *mlkem.Alg.NISTQuantumLevel != 3 {
					t.Errorf("ML-KEM-768 alg = %+v", mlkem.Alg)
				}
				eq(t, "ML-KEM-768 occurrences", occurrences(mlkem), []string{"51 ", "72 "})
				prop(t, find(t, inv, "KYBER-768"), "ike-transform-id", "1081")
				prop(t, find(t, inv, "KYBER-768"), "ike-transform-id:private-use", "true")
				prop(t, find(t, inv, "HQC-192"), "ike-transform-id", "1093")
				if _, ok := mlkem.Properties["cbom-netscan:fortios:ike-transform-id:private-use"]; ok {
					t.Errorf("ML-KEM-768 marked private-use")
				}
				prop(t, mlkem, "ike-transform-id", "36")
				prop(t, find(t, inv, "ECP-384"), "ike-transform-id", "20")
				prop(t, find(t, inv, "ECP-521"), "ike-transform-id", "21")
				levels := map[string]string{}
				for _, n := range []string{"ECP-384", "ECP-521", "KYBER-768", "AES-256-GCM", "HMAC-SHA256"} {
					levels[n] = "unset"
					if l := find(t, inv, n).Alg.NISTQuantumLevel; l != nil {
						levels[n] = fmt.Sprint(*l)
					}
				}
				if fmt.Sprint(levels) != fmt.Sprint(map[string]string{
					"ECP-384": "0", "ECP-521": "0", // classical key agreement
					"KYBER-768": "unset", "AES-256-GCM": "unset", "HMAC-SHA256": "unset",
				}) {
					t.Errorf("nistQuantumSecurityLevel = %v", levels)
				}

				n := 0
				for _, a := range inv.Assets {
					if a.Name == "AES-256-GCM" {
						n++
					}
				}
				if n != 1 {
					t.Errorf("AES-256-GCM components = %d, want 1 shared component", n)
				}
				aes := find(t, inv, "AES-256-GCM")
				if aes.OID != "2.16.840.1.101.3.4.1.46" {
					t.Errorf("AES-256-GCM OID = %q", aes.OID)
				}
				if aes.Alg.ClassicalSecurityLevel == nil || *aes.Alg.ClassicalSecurityLevel != 256 {
					t.Errorf("AES-256-GCM classicalSecurityLevel = %v, want 256", aes.Alg.ClassicalSecurityLevel)
				}
				eq(t, "AES-256-GCM functions", aes.Alg.CryptoFunctions, []string{"encrypt", "decrypt"})
				eq(t, "AES-256-GCM occurrences", occurrences(aes), []string{"35 ", "49 ", "61 ", "71 "})

				hqp2 := find(t, inv, p2+"hq-p2")
				eq(t, "hq-p2 dependsOn", names(inv, hqp2.DependsOn), []string{p1 + "hq-ikev2"})
				eq(t, "hq-p2 encr", names(inv, hqp2.Proto.IKEEncr), []string{"AES-256-GCM", "ChaCha20-Poly1305"})
				eq(t, "hq-p2 ke", names(inv, hqp2.Proto.IKEKE), []string{"ECP-384"})
				prop(t, hqp2, "pfs:source", "default")

				brp2 := find(t, inv, p2+"branch-p2")
				eq(t, "branch-p2 dependsOn", names(inv, brp2.DependsOn), []string{p1 + "branch-ikev1"})
				eq(t, "branch-p2 refs (IKEv1 parent, no PFS)", names(inv, brp2.Proto.Refs), []string{"AES-128-CBC", "HMAC-SHA1"})
				prop(t, brp2, "pfs:value", "disable")

				pqp2 := find(t, inv, p2+"pqc-p2")
				eq(t, "pqc-p2 ke", names(inv, pqp2.Proto.IKEKE), []string{"ECP-384", "ML-KEM-768"})
				prop(t, pqp2, "dhgrp:source", "default")

				eq(t, "warnings", warnCodes(inv), []string{"plaintext-psk"})
			},
		},
		{
			name: "numeric_addke_and_765_default",
			cfg:  hdr765 + "config vpn ipsec phase1-interface\n    edit \"t\"\n        set ike-version 2\n        set proposal aes256gcm-prfsha384\n        set addke1 36\n    next\nend\n",
			check: func(t *testing.T, inv *model.Inventory) {
				tn := find(t, inv, p1+"t")
				eq(t, "ke", names(inv, tn.Proto.IKEKE), []string{"ECP-384", "ML-KEM-768"})
				prop(t, tn, "addke1:value", "36")
				propHas(t, tn, "dhgrp:default-note", "Model-dependent")
			},
		},
		{
			// RFC 9370 additional key exchanges are IKEv2-only: on an IKEv1
			// tunnel (and its phase2) they are recorded but not counted.
			name: "addke_ignored_on_ikev1",
			cfg: hdr767 + `config vpn ipsec phase1-interface
    edit "v1"
        set ike-version 1
        set proposal aes256-sha256
        set addke1 36
    next
end
config vpn ipsec phase2-interface
    edit "v1-p2"
        set phase1name "v1"
        set proposal aes256-sha256
        set addke1 ml-kem-768
    next
end
`,
			check: func(t *testing.T, inv *model.Inventory) {
				tn := find(t, inv, p1+"v1")
				eq(t, "v1 refs", names(inv, tn.Proto.Refs), []string{"AES-256-CBC", "HMAC-SHA256", "PRF-HMAC-SHA256", "ECP-384"})
				prop(t, tn, "addke1:value", "36")
				prop(t, tn, "addke:applies", "no")
				p := find(t, inv, p2+"v1-p2")
				eq(t, "v1-p2 refs", names(inv, p.Proto.Refs), []string{"AES-256-CBC", "HMAC-SHA256", "ECP-384"})
				prop(t, p, "addke:applies", "no")
				for _, a := range inv.Assets {
					if a.Name == "ML-KEM-768" {
						t.Errorf("ML-KEM-768 component emitted although no IKEv2 tunnel uses it")
					}
				}
				eq(t, "warnings", warnCodes(inv), []string{"addke-not-ikev2", "addke-not-ikev2"})
			},
		},
		{
			name: "addke_not_counted_when_version_unknown",
			cfg:  hdr748 + "config vpn ipsec phase1-interface\n    edit \"u\"\n        set proposal aes256-sha256\n        set addke1 36\n    next\nend\nconfig vpn ipsec phase2-interface\n    edit \"orphan\"\n        set phase1name \"none\"\n        set addke1 36\n        set pfs enable\n    next\nend\n",
			check: func(t *testing.T, inv *model.Inventory) {
				tn := find(t, inv, p1+"u")
				prop(t, tn, "addke:applies", "unknown")
				prop(t, tn, "addke1:value", "36")
				for _, n := range names(inv, tn.Proto.Refs) {
					if n == "ML-KEM-768" {
						t.Errorf("ML-KEM-768 counted although the IKE version is unknown")
					}
				}
				prop(t, find(t, inv, p2+"orphan"), "addke:applies", "unknown")
				eq(t, "warnings", warnCodes(inv), []string{"addke-applies-unknown", "unknown-phase1", "addke-applies-unknown", "no-default-table"})
				if w := inv.Warnings[0]; w.Ev.Line != 5 || !strings.Contains(w.Message, p1+"u sets addke but its IKE version is unknown") {
					t.Errorf("addke-applies-unknown warning = %+v; want the tunnel name and the addke1 line (5)", w)
				}
			},
		},
		{
			name: "764_default_dhgrp_14",
			cfg:  hdr764 + "config vpn ipsec phase1-interface\n    edit \"t\"\n        set proposal aes256-sha256\n    next\nend\n",
			check: func(t *testing.T, inv *model.Inventory) {
				tn := find(t, inv, p1+"t")
				prop(t, tn, "dhgrp:value", "14")
				eq(t, "refs", names(inv, tn.Proto.Refs), []string{"AES-256-CBC", "HMAC-SHA256", "PRF-HMAC-SHA256", "MODP-2048"})
			},
		},
		{
			name: "no_table_reports_unknown",
			cfg:  hdr748 + "config vpn ipsec phase1-interface\n    edit \"t\"\n        set proposal aes256-sha256\n    next\nend\nconfig vpn ipsec phase2-interface\n    edit \"t2\"\n        set phase1name \"t\"\n    next\nend\n",
			check: func(t *testing.T, inv *model.Inventory) {
				eq(t, "warnings", warnCodes(inv), []string{"no-default-table"})
				tn := find(t, inv, p1+"t")
				if tn.Proto.Version != "" || len(tn.Proto.Refs) == 0 {
					t.Errorf("unknown IKE version: version %q refs %v; want no version and cryptoRefArray", tn.Proto.Version, tn.Proto.Refs)
				}
				prop(t, tn, "ike-version:source", "unknown")
				prop(t, tn, "dhgrp:source", "unknown")
				prop(t, tn, "addke:source", "unknown")
				prop(t, find(t, inv, p2+"t2"), "pfs:source", "unknown")
			},
		},
		{
			name: "proposal_default_is_undocumented",
			cfg:  hdr767 + "config vpn ipsec phase1-interface\n    edit \"t\"\n    next\nend\n",
			check: func(t *testing.T, inv *model.Inventory) {
				tn := find(t, inv, p1+"t")
				prop(t, tn, "proposal:source", "unknown")
				propHas(t, tn, "proposal:unknown-reason", "no documented default")
				if len(tn.Proto.IKEEncr)+len(tn.Proto.Refs) == 0 {
					t.Fatalf("expected the DH default and PSK-less tunnel to still reference the DH group")
				}
				for _, n := range names(inv, tn.Proto.Refs) {
					if strings.Contains(n, "AES") || strings.Contains(n, "HMAC") {
						t.Errorf("cipher %q reported although the proposal is unknown", n)
					}
				}
			},
		},
		{
			name: "unknown_phase1_reference",
			cfg:  hdr767 + "config vpn ipsec phase2-interface\n    edit \"lost\"\n        set phase1name \"missing\"\n        set proposal aes256gcm\n    next\nend\n",
			check: func(t *testing.T, inv *model.Inventory) {
				eq(t, "warnings", warnCodes(inv), []string{"unknown-phase1"})
				p := find(t, inv, p2+"lost")
				if len(p.DependsOn) != 0 || len(p.Proto.IKEEncr) != 0 {
					t.Errorf("orphan phase2: dependsOn %v, encr %v; want neither", p.DependsOn, p.Proto.IKEEncr)
				}
				eq(t, "refs", names(inv, p.Proto.Refs), []string{"AES-256-GCM", "ECP-384"})
			},
		},
		{
			// Phase2 allows ESP NULL encryption (null-sha256) and NULL
			// integrity (aes256-null). Both must appear as algorithm
			// components; reporting only the other half would hide that
			// the tunnel can run without encryption or without a MAC.
			name: "phase2_null_proposals",
			cfg: hdr767 + `config vpn ipsec phase1-interface
    edit "t"
        set ike-version 2
        set proposal aes256gcm-prfsha384
    next
end
config vpn ipsec phase2-interface
    edit "t2"
        set phase1name "t"
        set proposal null-sha256 aes256-null
    next
end
`,
			check: func(t *testing.T, inv *model.Inventory) {
				p := find(t, inv, p2+"t2")
				eq(t, "t2 encr", names(inv, p.Proto.IKEEncr), []string{"NULL", "AES-256-CBC"})
				eq(t, "t2 integ", names(inv, p.Proto.IKEInteg), []string{"HMAC-SHA256", "NULL-MAC"})
				prop(t, p, "proposal:value", "null-sha256 aes256-null")
				nullEnc := find(t, inv, "NULL")
				if nullEnc.Alg.Primitive != "other" || nullEnc.Alg.ClassicalSecurityLevel == nil || *nullEnc.Alg.ClassicalSecurityLevel != 0 {
					t.Errorf("NULL alg = %+v; want primitive other and 0 classical bits", nullEnc.Alg)
				}
				nullMAC := find(t, inv, "NULL-MAC")
				if nullMAC.Alg.Primitive != "mac" || nullMAC.Alg.ClassicalSecurityLevel == nil || *nullMAC.Alg.ClassicalSecurityLevel != 0 {
					t.Errorf("NULL-MAC alg = %+v; want primitive mac and 0 classical bits", nullMAC.Alg)
				}
			},
		},
		{
			// IKE has no NULL transforms: a phase1 token with a null half
			// is warned about as an unknown option (kept in proposal:value)
			// and adds no algorithm, so no NULL, NULL-MAC, or NULL-PRF, and
			// none of its other half either.
			name: "phase1_null_tokens_add_nothing",
			cfg: hdr767 + `config vpn ipsec phase1-interface
    edit "t"
        set ike-version 2
        set proposal aes256-null null-sha384 aes128-sha256
    next
end
`,
			check: func(t *testing.T, inv *model.Inventory) {
				p := find(t, inv, p1+"t")
				eq(t, "t encr", names(inv, p.Proto.IKEEncr), []string{"AES-128-CBC"})
				eq(t, "t integ", names(inv, p.Proto.IKEInteg), []string{"HMAC-SHA256"})
				eq(t, "t prf", names(inv, p.Proto.IKEPRF), []string{"PRF-HMAC-SHA256"})
				eq(t, "warnings", warnCodes(inv), []string{"unknown-token", "unknown-token"})
				prop(t, p, "proposal:value", "aes256-null null-sha384 aes128-sha256")
				for _, a := range inv.Assets {
					switch a.Name {
					case "NULL", "NULL-MAC", "NULL-PRF", "AES-256-CBC", "HMAC-SHA384", "PRF-HMAC-SHA384":
						t.Errorf("phase1 null token added %q", a.Name)
					}
				}
			},
		},
		{
			name: "policy_based_tables",
			cfg:  hdr767 + "config vpn ipsec phase1\n    edit \"pb\"\n        set ike-version 2\n        set proposal aes128gcm-prfsha256\n    next\nend\nconfig vpn ipsec phase2\n    edit \"pb2\"\n        set phase1name \"pb\"\n        set proposal aes128gcm\n    next\nend\n",
			check: func(t *testing.T, inv *model.Inventory) {
				p := find(t, inv, "FortiOS IPsec phase2 pb2")
				eq(t, "dependsOn", names(inv, p.DependsOn), []string{"FortiOS IPsec phase1 pb"})
				eq(t, "encr", names(inv, p.Proto.IKEEncr), []string{"AES-128-GCM"})
			},
		},
		{
			name: "multi_vdom",
			cfg:  fixture(t, "ipsec-multivdom-7.6.conf"),
			check: func(t *testing.T, inv *model.Inventory) {
				root := find(t, inv, p1+"to-dc (vdom root)")
				branch := find(t, inv, p1+"to-dc (vdom branch)")
				prop(t, root, "scope", "vdom root")
				prop(t, root, "dhgrp:source", "default")
				prop(t, branch, "dhgrp:value", "14")
				eq(t, "AES-256-CBC occurrences", occurrences(find(t, inv, "AES-256-CBC")), []string{"21 vdom root", "28 vdom root", "37 vdom branch"})
				eq(t, "root phase2 dependsOn", names(inv, find(t, inv, p2+"to-dc-p2 (vdom root)").DependsOn), []string{p1 + "to-dc (vdom root)"})
				eq(t, "warnings", warnCodes(inv), []string{})
			},
		},
		{
			// A leftover plaintext PSK on a signature tunnel is still reported
			// (presence, form, warning), but is not part of the auth transform.
			name: "leftover_psk_on_signature_tunnel",
			cfg:  hdr767 + "config vpn ipsec phase1-interface\n    edit \"sig\"\n        set ike-version 2\n        set proposal aes256gcm-prfsha384\n        set authmethod signature\n        set psksecret c3ludGhldGljLWxlZnRvdmVy\n    next\nend\n",
			check: func(t *testing.T, inv *model.Inventory) {
				tn := find(t, inv, p1+"sig")
				prop(t, tn, "psksecret", "present")
				prop(t, tn, "psksecret:unused", "authmethod is signature")
				if len(tn.Proto.IKEAuth) != 0 {
					t.Errorf("unused PSK put in the auth transform: %v", names(inv, tn.Proto.IKEAuth))
				}
				prop(t, find(t, inv, p1+"sig pre-shared key"), "psksecret:form", "plaintext")
				eq(t, "warnings", warnCodes(inv), []string{"plaintext-psk"})
				if w := inv.Warnings[0]; w.Ev.Line != 7 || strings.Contains(w.Message, "c3lu") {
					t.Errorf("plaintext-psk warning = %+v; want line 7 and no value", w)
				}
			},
		},
		{
			// M2: certificate names resolve in the tunnel's VDOM, then in
			// global; a name with no local certificate gives a warning, and an
			// unparseable certificate is still depended on but adds no auth
			// algorithm. A psk tunnel's certificate field is not linked.
			name: "signature_tunnels_link_certificates",
			cfg: strings.Replace(hdr767, "vdom=0", "vdom=1", 1) + `config vdom
edit root
next
end
config global
config vpn certificate local
    edit "shared-gw"
        set certificate "` + pemFile(t, "gw-ecdsa.pem") + `"
    next
end
end
config vdom
edit root
config vpn certificate local
    edit "broken"
        set certificate "-----BEGIN CERTIFICATE-----
bm90IGEgY2VydGlmaWNhdGU=
-----END CERTIFICATE-----"
    next
end
config vpn ipsec phase1-interface
    edit "sig"
        set ike-version 2
        set authmethod signature
        set certificate "shared-gw" "broken" "Fortinet_Factory"
    next
    edit "psk"
        set ike-version 2
        set certificate "shared-gw"
        set psksecret ENC c3ludGhldGljLXBzaw==
    next
end
end
`,
			check: func(t *testing.T, inv *model.Inventory) {
				sig := find(t, inv, p1+"sig (vdom root)")
				eq(t, "sig dependsOn", names(inv, sig.DependsOn), []string{
					"FortiOS certificate local shared-gw (global)", "FortiOS certificate local broken (vdom root)",
				})
				eq(t, "sig auth", names(inv, sig.Proto.IKEAuth), []string{"ECDSA-P256"})
				psk := find(t, inv, p1+"psk (vdom root)")
				if len(psk.DependsOn) != 0 {
					t.Errorf("psk tunnel depends on %v; only signature tunnels use their certificate", names(inv, psk.DependsOn))
				}
				eq(t, "psk auth", names(inv, psk.Proto.IKEAuth), []string{p1 + "psk (vdom root) pre-shared key"})
				eq(t, "warnings", warnCodes(inv), []string{"cert-unparseable", "unknown-certificate"})
				for _, w := range inv.Warnings {
					if w.Code == "unknown-certificate" && (!strings.Contains(w.Message, `"Fortinet_Factory"`) || w.Ev.Line == 0 || w.Ev.Context != "vdom root") {
						t.Errorf("unknown-certificate warning = %+v; want the name, line, and scope", w)
					}
				}
			},
		},
		{
			name: "secrets_never_output",
			cfg: hdr767 + `config vpn ipsec phase1-interface
    edit "m"
        set proposal aes256-sha256 "ENC c3ludGhldGljLWJsb2I="
        set psksecret FortinetPasswordMask
        set certificate "c3ludGhldGljLWNlcnQ="
        set ppk-secret ENC c3ludGhldGljLXBwaw==
    next
end
`,
			check: func(t *testing.T, inv *model.Inventory) {
				prop(t, find(t, inv, p1+"m pre-shared key"), "psksecret:form", "masked")
				eq(t, "warnings", warnCodes(inv), []string{"unknown-token", "unknown-token"})
				prop(t, find(t, inv, p1+"m"), "proposal:value", "aes256-sha256")
				prop(t, find(t, inv, p1+"m"), "certificate:value", "")
				prop(t, find(t, inv, p1+"m"), "ppk:value", "disable")
				prop(t, find(t, inv, p1+"m"), "ppk-secret", "present")
				prop(t, find(t, inv, p1+"m"), "ppk-secret:unused", "ppk is disable")
				prop(t, find(t, inv, p1+"m post-quantum preshared key"), "ppk-secret:form", "ENC")
			},
		},
		{
			name: "ppk_require",
			cfg: hdr767 + `config vpn ipsec phase1-interface
    edit "pq"
        set ike-version 2
        set proposal aes256-sha256
        set ppk require
        set ppk-secret ENC c3ludGhldGljLXBwaw==
    next
end
`,
			check: func(t *testing.T, inv *model.Inventory) {
				tun := find(t, inv, p1+"pq")
				prop(t, tun, "ppk:source", "configured")
				prop(t, tun, "ppk:value", "require")
				prop(t, tun, "ppk-secret", "present")
				eq(t, "ppk dependsOn", names(inv, tun.DependsOn), []string{p1 + "pq post-quantum preshared key"})
				if len(tun.Proto.IKEAuth) != 0 {
					t.Errorf("IKEAuth = %v; PPK is not an IKE auth transform", names(inv, tun.Proto.IKEAuth))
				}
				prop(t, find(t, inv, p1+"pq post-quantum preshared key"), "ppk-secret:form", "ENC")
				eq(t, "warnings", warnCodes(inv), []string{})
			},
		},
		{
			name: "ppk_plaintext",
			cfg: hdr767 + `config vpn ipsec phase1-interface
    edit "pq"
        set ppk allow
        set ppk-secret synthetic-ppk
    next
end
`,
			check: func(t *testing.T, inv *model.Inventory) {
				eq(t, "warnings", warnCodes(inv), []string{"plaintext-ppk"})
				prop(t, find(t, inv, p1+"pq post-quantum preshared key"), "ppk-secret:form", "plaintext")
			},
		},
		{
			name: "duplicate_edit_name",
			cfg: hdr767 + `config vpn ipsec phase1-interface
    edit "vpn"
        set ike-version 2
        set proposal aes256-sha256
    next
    edit "vpn"
        set ike-version 1
        set proposal 3des-sha1
    next
end
`,
			check: func(t *testing.T, inv *model.Inventory) {
				strong := find(t, inv, p1+"vpn")
				if strong.Proto.Version != "2" {
					t.Errorf("first vpn version = %q, want 2", strong.Proto.Version)
				}
				var weak *model.Asset
				for _, a := range inv.Assets {
					if a.Type == model.AssetTypeProtocol && strings.HasPrefix(a.Name, p1+"vpn (line ") {
						weak = a
					}
				}
				if weak == nil || weak.Proto.Version != "1" {
					t.Fatalf("second vpn not kept as its own component")
				}
				// Named after its edit line (7), the line the
				// duplicate-edit-name warning gives, not after its first
				// set line (8).
				if weak.Name != p1+"vpn (line 7)" {
					t.Errorf("second vpn name = %q, want %q", weak.Name, p1+"vpn (line 7)")
				}
				if !slices.Contains(names(inv, strong.Proto.IKEEncr), "AES-256-CBC") {
					t.Errorf("first vpn encr = %v, want AES-256-CBC", names(inv, strong.Proto.IKEEncr))
				}
				if !slices.Contains(names(inv, weak.Proto.Refs), "3DES-CBC") {
					t.Errorf("second vpn refs = %v, want 3DES-CBC", names(inv, weak.Proto.Refs))
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv := extract(t, tc.cfg)
			tc.check(t, inv)

			dump, err := json.Marshal(struct {
				A []*model.Asset
				W []model.Warning
			}{inv.Assets, inv.Warnings})
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range secretFragments {
				if strings.Contains(string(dump), s) {
					t.Errorf("inventory contains secret fragment %q", s)
				}
			}
		})
	}
}

// ARIA and SM4 proposals name only the cipher, so their CBC mode is marked as
// inferred; SEED-CBC (RFC 4196) and AES-CBC are not (issue #28).
func TestModeInferred(t *testing.T) {
	phase1 := func(proposal string) string {
		return "config vpn ipsec phase1-interface\n    edit \"t\"\n        set interface \"port1\"\n        set proposal " + proposal + "\n        set remote-gw 192.0.2.1\n    next\nend\n"
	}
	inv := extract(t, hdr767+phase1("aria256-sha256 seed-sha256 aes256-sha256"))
	prop(t, find(t, inv, "ARIA-256-CBC"), "mode:source", "inferred")
	for _, name := range []string{"SEED-CBC", "AES-256-CBC"} {
		if v, ok := find(t, inv, name).Properties["cbom-netscan:fortios:mode:source"]; ok {
			t.Errorf("%s: mode:source = %q, want none", name, v)
		}
	}
	inv = extract(t, "#config-version=FGVMH6-8.0.1-FW-build0123-260901:opmode=0:vdom=0:user=admin\n"+phase1("sm4-sm3"))
	prop(t, find(t, inv, "SM4-CBC"), "mode:source", "inferred")
}

// kex checks a cbom-netscan:kex: property; an empty want means it must be
// absent.
func kex(t *testing.T, a *model.Asset, key, want string) {
	t.Helper()
	got, ok := a.Properties["cbom-netscan:kex:"+key]
	if want == "" {
		if ok {
			t.Errorf("%s: kex:%s = %q, want none", a.Name, key, got)
		}
		return
	}
	if got != want {
		t.Errorf("%s: kex:%s = %q (present %v), want %q", a.Name, key, got, ok, want)
	}
}

// The key exchange options of IKE and IPsec components (MAPPING.md §4.5):
// the DH or PFS groups, each RFC 9370 round with none when it is optional,
// RFC 8784 PPK use, and none for a phase2 without PFS.
func TestKexOptions(t *testing.T) {
	tunnel := func(name, body string) string {
		return "    edit \"" + name + "\"\n        set interface \"port1\"\n        set remote-gw 192.0.2.1\n" + body + "    next\n"
	}
	ppk := "        set ppk-secret ENC c3ludGhldGljLXBwaw==\n"
	cfg := hdr767 + "config vpn ipsec phase1-interface\n" +
		tunnel("mandatory", "        set ike-version 2\n        set proposal aes256gcm-prfsha384\n        set dhgrp 20 21\n        set addke1 36\n") +
		tunnel("optional", "        set ike-version 2\n        set proposal aes256gcm-prfsha384\n        set dhgrp 20\n        set addke1 0 36\n        set addke2 none ml-kem-1024\n") +
		tunnel("v1", "        set ike-version 1\n        set proposal aes256-sha256\n        set dhgrp 14\n        set addke1 36\n") +
		tunnel("ppk-required", "        set ike-version 2\n        set proposal aes256-sha256\n        set ppk require\n"+ppk) +
		tunnel("ppk-optional", "        set ike-version 2\n        set proposal aes256-sha256\n        set ppk allow\n"+ppk) +
		tunnel("ppk-no-secret", "        set ike-version 2\n        set proposal aes256-sha256\n        set ppk require\n") +
		tunnel("ppk-v1", "        set ike-version 1\n        set proposal aes256-sha256\n        set ppk require\n"+ppk) +
		"end\nconfig vpn ipsec phase2-interface\n" +
		"    edit \"no-pfs\"\n        set phase1name \"mandatory\"\n        set pfs disable\n    next\n" +
		"    edit \"pfs\"\n        set phase1name \"optional\"\n        set pfs enable\n        set dhgrp 21\n        set addke1 0 37\n    next\n" +
		"end\n"
	inv := extract(t, cfg)

	m := find(t, inv, p1+"mandatory")
	kex(t, m, "options", "ECP-384 ECP-521")
	kex(t, m, "additional-1", "ML-KEM-768")
	kex(t, m, "additional-2", "")
	kex(t, m, "ppk", "")

	o := find(t, inv, p1+"optional")
	kex(t, o, "options", "ECP-384")
	kex(t, o, "additional-1", "none ML-KEM-768")
	kex(t, o, "additional-2", "none ML-KEM-1024")

	// RFC 9370 is IKEv2-only: an IKEv1 round does not apply.
	v1 := find(t, inv, p1+"v1")
	kex(t, v1, "options", "MODP-2048")
	kex(t, v1, "additional-1", "")

	kex(t, find(t, inv, p1+"ppk-required"), "ppk", "required")
	kex(t, find(t, inv, p1+"ppk-optional"), "ppk", "optional")
	kex(t, find(t, inv, p1+"ppk-no-secret"), "ppk", "")
	kex(t, find(t, inv, p1+"ppk-v1"), "ppk", "")

	// Without PFS a child SA's keys come from its phase1 alone.
	np := find(t, inv, p2+"no-pfs")
	kex(t, np, "options", "none")
	kex(t, np, "additional-1", "")
	pf := find(t, inv, p2+"pfs")
	kex(t, pf, "options", "ECP-521")
	kex(t, pf, "additional-1", "none ML-KEM-1024")
}

// An incomplete list never looks complete: an option the tool does not
// know, or one it dropped, is listed as unknown, and so are a round and a
// PPK whose IKE version is unknown. Options that are not known at all are
// not recorded.
func TestKexOptionsIncomplete(t *testing.T) {
	// hdr748 has no defaults table, so the version of a tunnel that does not
	// set ike-version is unknown, and so are fields it does not set.
	inv := extract(t, hdr748+`config vpn ipsec phase1-interface
    edit "u"
        set proposal aes256-sha256
        set dhgrp 20 99 x!
        set addke1 36
        set ppk require
        set ppk-secret ENC c3ludGhldGljLXBwaw==
    next
    edit "no-dhgrp"
        set ike-version 2
        set proposal aes256-sha256
    next
end
config vpn ipsec phase2-interface
    edit "pfs-unknown"
        set phase1name "no-dhgrp"
    next
end
`)
	u := find(t, inv, p1+"u")
	kex(t, u, "options", "ECP-384 unknown")
	kex(t, u, "additional-1", "unknown")
	kex(t, u, "ppk", "unknown")
	kex(t, find(t, inv, p1+"no-dhgrp"), "options", "")
	kex(t, find(t, inv, p2+"pfs-unknown"), "options", "")
}
