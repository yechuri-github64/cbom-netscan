// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// The configurations in this file are written by hand and dedicated to the
// public domain (CC0-1.0).

const panosFixtures = "../../pkg/panos/extract/testdata/"

// panosFile writes a configuration with these elements of a device, and
// returns the file's path.
func panosFile(t *testing.T, name, device string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	writeFile(t, path, `<config version="12.1.0" detail-version="12.1.4"><devices><entry name="localhost.localdomain">`+"\n"+
		device+"\n</entry></devices></config>\n")
	return path
}

var warningRE = regexp.MustCompile(`^(\S+\.xml|stdin):\d+: warning: .+ \[([a-z0-9-]+)\]$`)

// warningCodes are the codes of the warnings on stderr, each of which must
// name the file and a line.
func warningCodes(t *testing.T, file, stderr string) []string {
	t.Helper()
	var codes []string
	for line := range strings.Lines(stderr) {
		m := warningRE.FindStringSubmatch(strings.TrimSuffix(line, "\n"))
		if m == nil || m[1] != file {
			t.Errorf("not a warning about %s: %q", file, line)
			continue
		}
		codes = append(codes, m[2])
	}
	return codes
}

// The command gives the golden CBOMs of package extract, to a file and to
// stdout, and the warnings on stderr.
func TestPANOS_Golden(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1791676800")
	for name, warnings := range map[string][]string{
		"branch-10.2": {"section-not-inventoried", "disabled-not-inventoried"},
		"kyber-11.2":  {"ake-not-enabled", "ake-not-enabled", "section-not-inventoried", "template-settings-missing"},
		"mlkem-12.1":  nil,
	} {
		want, err := os.ReadFile("../../pkg/testdata/golden/panos-" + name + ".cdx.json")
		if err != nil {
			t.Fatal(err)
		}
		in, out := panosFixtures+name+".xml", filepath.Join(t.TempDir(), "pa.cdx.json")
		stdout, stderr, err := run(t, "panos", "--reproducible", in, "-o", out)
		if err != nil || stdout != "" {
			t.Fatalf("%s: err %v, stdout %q", name, err, stdout)
		}
		if got, _ := os.ReadFile(out); string(got) != string(want) {
			t.Errorf("%s: the CBOM differs from the golden one", name)
		}
		if got := warningCodes(t, name+".xml", stderr); !slices.Equal(got, warnings) {
			t.Errorf("%s: warnings %q, want %q", name, got, warnings)
		}
		if stdout, _, err := run(t, "panos", "--reproducible", in); err != nil || stdout != string(want) {
			t.Errorf("%s: stdout differs from the file: %v", name, err)
		}
	}
}

func TestPANOS_Stdin(t *testing.T) {
	data, err := os.ReadFile(panosFixtures + "kyber-11.2.xml")
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := runStdin(t, string(data), "panos", "-")
	if err != nil {
		t.Fatal(err)
	}
	if len(warningCodes(t, "stdin", stderr)) != 4 {
		t.Errorf("stderr:\n%s", stderr)
	}
	if !strings.Contains(stdout, `"location": "stdin"`) || strings.Contains(stdout, "kyber-11.2") {
		t.Error("the evidence does not name stdin")
	}
}

// Files that are no configuration of a firewall are refused with advice, and
// nothing of them is printed.
func TestPANOS_Refusals(t *testing.T) {
	const secret = "c3ludGhldGljLXNlY3JldA"
	dir := t.TempDir()
	for name, tc := range map[string]struct{ content, want string }{
		"empty":     {"", "the file is empty"},
		"fortios":   {"#config-version=FG100F-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\n", "this is a FortiOS backup"},
		"commands":  {"set network ike gateway gw authentication pre-shared-key key " + secret + "\n", "these are set commands, not XML; export the configuration as XML"},
		"bundle":    {"\x1f\x8b\x08\x00" + secret, "unpack it"},
		"truncated": {"<config version=\"12.1.0\"><devices><entry name=\"localhost.localdomain\">\n<network><ike><gateway><entry name=\"gw\"><authentication><pre-shared-key><key>" + secret, "line 2: the file ends in the middle"},
		"malformed": {"<config version=\"12.1.0\"><devices>\n<entry name=\"" + secret + "\"></config>", "line 2: this is not well-formed XML"},
		"panorama":  {"<config version=\"12.1.0\"><devices><entry name=\"localhost.localdomain\"><device-group><entry name=\"" + secret + "\"/></device-group></entry></devices></config>", "a Panorama management server"},
	} {
		in, out := filepath.Join(dir, name+".xml"), filepath.Join(dir, name+".cdx.json")
		writeFile(t, in, tc.content)
		stdout, stderr, err := run(t, "panos", in, "-o", out)
		if err == nil || !strings.HasPrefix(err.Error(), in+": ") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
		if strings.Contains(stdout+stderr, secret) {
			t.Errorf("%s: the output quotes the file:\n%s", name, stderr)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: a CBOM was written", name)
		}
	}
	if _, _, err := run(t, "panos", panosFixtures+"mlkem-12.1.xml", "--no-header"); err == nil {
		t.Error("--no-header is for FortiOS only")
	}
}

// The limits and the warnings of the reader count as for a FortiOS backup.
func TestPANOS_Limits(t *testing.T) {
	const ssh = "<deviceconfig><system><ssh-x/><tls-mode>mixed-mode</tls-mode><tls-mode>mixed-mode</tls-mode></system></deviceconfig>"
	in := panosFile(t, "fw.xml", ssh)
	_, stderr, err := run(t, "panos", in)
	if err != nil || !slices.Contains(warningCodes(t, "fw.xml", stderr), "duplicate-setting") {
		t.Fatalf("err %v, stderr:\n%s", err, stderr)
	}
	for _, flag := range []string{"--max-components", "--max-evidence"} {
		stdout, _, err := run(t, "panos", in, flag, "1")
		if err == nil || !strings.Contains(err.Error(), flag) || stdout != "" {
			t.Errorf("%s 1: err %v, stdout %q", flag, err, stdout)
		}
	}
	if _, _, err := run(t, "panos", in, "--max-size", "0"); err == nil || !strings.Contains(err.Error(), "--max-size") {
		t.Errorf("--max-size 0: err %v", err)
	}
}

// weakFirewall is the configuration of a firewall of a release that has every
// weak algorithm and version which the release offers and a rule covers.
func weakFirewall(t *testing.T, release string) string {
	t.Helper()
	pem, err := os.ReadFile("../../pkg/fortios/extract/certs/testdata/fgvm-rsa1024.pem")
	if err != nil {
		t.Fatal(err)
	}
	des, oldTLS := "", ""
	if release == "10.1.14" {
		des = "<member>des</member>"
	}
	if release == "10.1.14" || release == "11.1.6" {
		oldTLS = "<enc-algo-3des>yes</enc-algo-3des><enc-algo-rc4>yes</enc-algo-rc4>"
	}
	const (
		psk         = `<pre-shared-key><key>-AQ==c3ludGhldGljLXNlY3JldC0wMQ==</key></pre-shared-key>`
		certificate = `<certificate><local-certificate><name>web</name></local-certificate></certificate>`
	)
	gateway := func(name, authentication, protocol string) string {
		return `<entry name="` + name + `"><authentication>` + authentication + `</authentication><protocol>` + protocol + `</protocol></entry>` + "\n"
	}
	tunnel := func(name, gateway, profile string) string {
		return `<entry name="` + name + `"><auto-key><ike-gateway><entry name="` + gateway + `"/></ike-gateway>` +
			`<ipsec-crypto-profile>` + profile + `</ipsec-crypto-profile></auto-key></entry>` + "\n"
	}
	return `<?xml version="1.0"?>
<config version="` + release[:4] + `.0" detail-version="` + release + `">
<shared>
<certificate><entry name="web"><public-key>` + string(pem) + `</public-key></entry></certificate>
<ssl-tls-service-profile><entry name="web">
<certificate>web</certificate>
<protocol-settings><min-version>tls1-0</min-version><max-version>tls1-2</max-version>` + oldTLS + `
<auth-algo-sha1>yes</auth-algo-sha1></protocol-settings>
</entry></ssl-tls-service-profile>
</shared>
<devices><entry name="localhost.localdomain">
<deviceconfig><system>
<ssl-tls-service-profile>web</ssl-tls-service-profile>
<ssh><mgmt><server-profile>ssh</server-profile></mgmt><profiles><mgmt-profiles><server-profiles><entry name="ssh">
<ciphers><member>aes128-cbc</member></ciphers>
<kex><member>diffie-hellman-group14-sha1</member></kex>
<mac><member>hmac-sha1</member></mac>
</entry></server-profiles></mgmt-profiles></profiles></ssh>
</system></deviceconfig>
<network><ike>
<gateway>
` + gateway("aggressive", psk, "<version>ikev1</version><ikev1><exchange-mode>aggressive</exchange-mode><ike-crypto-profile>weak</ike-crypto-profile></ikev1>") +
		gateway("certificate", certificate, "<version>ikev1</version><ikev1><exchange-mode>auto</exchange-mode><ike-crypto-profile>weak</ike-crypto-profile></ikev1>") +
		gateway("fallback", psk, "<version>ikev2-preferred</version><ikev1><exchange-mode>auto</exchange-mode><ike-crypto-profile>weak</ike-crypto-profile></ikev1><ikev2><ike-crypto-profile>weak</ike-crypto-profile></ikev2>") +
		gateway("new", psk, "<version>ikev2</version><ikev2><ike-crypto-profile>weak</ike-crypto-profile></ikev2>") + `
</gateway>
<crypto-profiles>
<ike-crypto-profiles><entry name="weak">
<encryption>` + des + `<member>3des</member><member>aes-128-cbc</member></encryption>
<hash><member>md5</member><member>sha1</member></hash>
<dh-group><member>group1</member><member>group2</member><member>group5</member><member>group14</member></dh-group>
</entry></ike-crypto-profiles>
<ipsec-crypto-profiles>
<entry name="weak-esp"><esp><encryption>` + des + `<member>3des</member><member>null</member></encryption><authentication><member>md5</member><member>sha1</member><member>none</member></authentication></esp><dh-group>group1</dh-group></entry>
<entry name="weak-ah"><ah><authentication><member>md5</member><member>sha1</member></authentication></ah><dh-group>no-pfs</dh-group></entry>
</ipsec-crypto-profiles>
</crypto-profiles></ike>
<tunnel><ipsec>
` + tunnel("aggressive", "aggressive", "weak-esp") + tunnel("fallback", "fallback", "weak-ah") + tunnel("new", "new", "weak-esp") + `</ipsec></tunnel>
</network>
<vsys><entry name="vsys1">
<captive-portal><enable-captive-portal>yes</enable-captive-portal><ssl-tls-service-profile>web</ssl-tls-service-profile></captive-portal>
<global-protect>
<global-protect-gateway><entry name="gp"><ssl-tls-service-profile>web</ssl-tls-service-profile></entry></global-protect-gateway>
<global-protect-portal><entry name="gp"><portal-config><ssl-tls-service-profile>web</ssl-tls-service-profile></portal-config></entry></global-protect-portal>
</global-protect>
</entry></vsys>
</entry></devices>
</config>
`
}

// From the configuration to the report: every weak setting is found, and every
// finding has a change that fits the release. Nothing can be suggested for SSH
// and certificates, for which PAN-OS has no post-quantum algorithms.
func TestPANOS_WeakFirewall(t *testing.T) {
	findings := []string{
		"ah-alone", "ffc-below-2048", "ffc-below-3072", "ikev1", "ikev1-aggressive-cert", "ikev1-aggressive-psk", "ikev1-auto-psk",
		"md5-mac", "no-encryption", "no-integrity", "rsa-below-2048", "rsa-below-3072", "sha1-mac", "tdea", "tls-1.0", "tls-1.1",
	}
	for release, more := range map[string][]string{"10.1.14": {"des", "rc4"}, "11.1.6": {"rc4"}, "11.2.7": nil, "12.1.4": nil, "12.2.1": nil} {
		dir := t.TempDir()
		in, cbom := filepath.Join(dir, "weak.xml"), filepath.Join(dir, "weak.cdx.json")
		writeFile(t, in, weakFirewall(t, release))
		if _, stderr, err := run(t, "panos", in, "-o", cbom); err != nil {
			t.Fatalf("%s: %v\n%s", release, err, stderr)
		}
		out, _, err := run(t, "assess", "-f", "json", cbom)
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			Findings []struct{ Rule string }
			NoChange []struct{ Name, Reason string }
		}
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{}
		for _, f := range r.Findings {
			found[f.Rule] = true
		}
		if got, want := slices.Sorted(maps.Keys(found)), slices.Sorted(slices.Values(append(more, findings...))); !slices.Equal(got, want) {
			t.Errorf("%s: findings %q, want %q", release, got, want)
		}
		if len(r.NoChange) != 2 || r.NoChange[0].Name != "PAN-OS admin SSH" || r.NoChange[1].Name != "Authentication" {
			t.Errorf("%s: no change for %q", release, r.NoChange)
		}
	}
}

// A change that asks for a setting gets it from what the reader records: each
// configuration has the changes for it, and not those for another.
func TestPANOS_ChangesBySetting(t *testing.T) {
	const (
		deviceconfig = "<deviceconfig><system>%s</system></deviceconfig>"
		// Admin HTTPS and SSH are off.
		quiet = "<service><disable-https>yes</disable-https><disable-ssh>yes</disable-ssh></service>"
		noSSH = "<service><disable-ssh>yes</disable-ssh></service>"

		gateway = "<network><ike><gateway><entry name=\"gw\"><protocol><version>ikev2</version><ikev2><ike-crypto-profile>p</ike-crypto-profile>" +
			"<pq-ppk><enabled>yes</enabled><negotiation-mode>mandatory</negotiation-mode><keys><entry name=\"k\"><key>-AQ==c3ludGhldGljLXNlY3JldC0wMQ==</key><enabled>yes</enabled></entry></keys></pq-ppk>" +
			"</ikev2></protocol></entry></gateway>%s</ike></network>"
		profile = "<crypto-profiles><ike-crypto-profiles><entry name=\"p\"><encryption><member>aes-256-cbc</member></encryption><hash><member>sha384</member></hash><dh-group><member>group20</member></dh-group></entry></ike-crypto-profiles></crypto-profiles>"

		globalProtect = "<vsys><entry name=\"vsys1\"><global-protect><global-protect-gateway><entry name=\"gp\"><ssl-tls-service-profile>tls</ssl-tls-service-profile></entry></global-protect-gateway></global-protect>" +
			"<ssl-tls-service-profile><entry name=\"tls\"><protocol-settings><min-version>tls1-3</min-version><max-version>tls1-3</max-version><post-quantum-cryptography>%s</post-quantum-cryptography></protocol-settings></entry></ssl-tls-service-profile></entry></vsys>"
		x25519 = "<keyxchg-algo-x25519-mlkem768>yes</keyxchg-algo-x25519-mlkem768>"
		p384   = "<keyxchg-algo-p384-mlkem1024>yes</keyxchg-algo-p384-mlkem1024>"
	)
	system := func(settings string) string { return fmt.Sprintf(deviceconfig, settings) }
	recorded := map[string]map[string]bool{} // the values of each property
	for _, tc := range []struct {
		name, release, config string
		changes               string // the changes, without precautions
		reason                string // a part of the reason that there is none, for the first protocol
	}{
		{"no profile, 10.2", "10.2.9", system(noSSH), "admin-https-tls-min-1.2 admin-https-upgrade-12.1.2", ""},
		{"no profile, 11.0", "11.0.4", system(noSSH), "admin-https-tls-min-1.2 admin-https-upgrade-12.1.2", ""},
		{"every version", "11.0.4", system(noSSH + "<tls-mode>mixed-mode</tls-mode>"), "admin-https-tls-mode admin-https-upgrade-12.1.2", ""},
		{"every version, 11.1", "11.1.6", system(noSSH + "<tls-mode>mixed-mode</tls-mode>"), "admin-https-tls-mode admin-https-upgrade-12.1.2", ""},
		{"no TLS 1.3", "11.1.6", system(noSSH + "<tls-mode>exclude-tlsv1.3</tls-mode>"), "admin-https-tls-min-1.2 admin-https-upgrade-12.1.2", ""},
		{"a mode that this release does not have", "12.1.4", system(noSSH + "<tls-mode>mixed-mode</tls-mode>"), "admin-https-own-profile", ""},
		{"no profile, 12.1", "12.1.4", system(noSSH), "admin-https-own-profile", ""},
		{"a profile that is not there", "12.1.4", system(noSSH + "<ssl-tls-service-profile>gone</ssl-tls-service-profile>"), "", "the SSL/TLS service profile is not in the file"},
		{"no profile, but a manager", "12.1.4", system(noSSH + "<panorama><cloud-service/></panorama>"), "", "Strata Cloud Manager manages this firewall and can set one"},
		{"GlobalProtect, one group", "12.1.8", system(quiet) + fmt.Sprintf(globalProtect, p384), "globalprotect-mlkem", ""},
		{"GlobalProtect, its group off", "12.1.8", system(quiet) + fmt.Sprintf(globalProtect, strings.Replace(x25519, "yes", "no", 1)), "globalprotect-mlkem", ""},
		{"GlobalProtect, its group", "12.1.8", system(quiet) + fmt.Sprintf(globalProtect, x25519), "", "a post-quantum key exchange is offered already"},
		{"a preshared key", "12.1.4", system(quiet) + fmt.Sprintf(gateway, profile), "ipsec-mlkem", ""},
		{"a preshared key, and no profile", "12.1.4", system(quiet) + fmt.Sprintf(gateway, ""), "", "is offered too is not known: the IKE crypto profile is not in the file"},
	} {
		dir := t.TempDir()
		in, cbom := filepath.Join(dir, "fw.xml"), filepath.Join(dir, "fw.cdx.json")
		writeFile(t, in, `<config version="`+tc.release[:4]+`.0" detail-version="`+tc.release+`"><devices><entry name="localhost.localdomain">`+tc.config+"</entry></devices></config>")
		if _, stderr, err := run(t, "panos", in, "-o", cbom); err != nil {
			t.Fatalf("%s: %v\n%s", tc.name, err, stderr)
		}
		out, _, err := run(t, "assess", "-r", "pqc,classical", "-f", "json", cbom)
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			Changes  []struct{ ID string }
			NoChange []struct{ Reason string }
		}
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatal(err)
		}
		var changes []string
		for _, c := range r.Changes {
			changes = append(changes, c.ID)
		}
		if got := strings.Join(changes, " "); got != tc.changes {
			t.Errorf("%s: changes %q, want %q", tc.name, got, tc.changes)
		}
		if len(r.NoChange) == 0 || !strings.Contains(r.NoChange[0].Reason, tc.reason) {
			t.Errorf("%s: without a change %+v, want the reason %q", tc.name, r.NoChange, tc.reason)
		}
		data, err := os.ReadFile(cbom)
		if err != nil {
			t.Fatal(err)
		}
		var b struct {
			Components []struct {
				Properties []struct{ Name, Value string }
			}
		}
		if err := json.Unmarshal(data, &b); err != nil {
			t.Fatal(err)
		}
		for _, c := range b.Components {
			for _, p := range c.Properties {
				name := strings.TrimPrefix(p.Name, "cbom-netscan:panos:")
				if recorded[name] == nil {
					recorded[name] = map[string]bool{}
				}
				recorded[name][p.Value] = true
			}
		}
	}
	table, err := rules.PANOSChanges()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range table.Changes {
		for name, values := range c.When.Settings {
			for _, v := range values {
				if n++; v != "" && !recorded[name][v] {
					t.Errorf("%s asks for %s = %s, which no CBOM here has", c.ID, name, v)
				}
			}
		}
	}
	if n == 0 {
		t.Error("no change asks for a setting")
	}
}
