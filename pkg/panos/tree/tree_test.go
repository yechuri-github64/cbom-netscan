// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package tree

// The configurations below are written by hand and dedicated to the public
// domain (CC0-1.0). They hold no data of a real device.

import (
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// secret is the base64 of "synthetic-secret", which no output may contain.
const secret = "c3ludGhldGljLXNlY3JldA=="

const small = `<?xml version="1.0"?>
<config version="11.2.0" urldb="paloaltonetworks" detail-version="11.2.7">
  <mgt-config>
    <users>
      <entry name="admin">
        <phash>` + secret + `</phash>
      </entry>
    </users>
  </mgt-config>
  <shared>
    <certificate>
      <entry name="web">
        <common-name>` + secret + `</common-name>
        <public-key>-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----</public-key>
        <private-key>-AQ==` + secret + `</private-key>
      </entry>
    </certificate>
  </shared>
  <devices>
    <entry name="localhost.localdomain">
      <network>
        <ike>
          <gateway>
            <entry name="branch 1">
              <authentication>
                <pre-shared-key>
                  <key>-AQ==` + secret + `</key>
                </pre-shared-key>
              </authentication>
              <protocol>
                <version>ikev2</version>
                <ikev2>
                  <pq-ppk>
                    <enabled>yes</enabled>
                    <keys>
                      <entry name="one">
                        <key>` + secret + `</key>
                        <enabled>yes</enabled>
                      </entry>
                    </keys>
                  </pq-ppk>
                </ikev2>
              </protocol>
              <peer-address>
                <ip>192.0.2.1</ip>
              </peer-address>
            </entry>
          </gateway>
          <crypto-profiles>
            <ike-crypto-profiles>
              <entry name="p">
                <encryption>
                  <member>aes-256-gcm</member>
                  <member>aes-256-cbc</member>
                </encryption>
                <ake><ake-1><member>ml-kem-768</member></ake-1></ake>
              </entry>
            </ike-crypto-profiles>
          </crypto-profiles>
        </ike>
        <tunnel>
          <global-protect-gateway>
            <entry name="gp"><ipsec><third-id>` + secret + `</third-id></ipsec></entry>
          </global-protect-gateway>
        </tunnel>
      </network>
      <vsys>
        <entry name="vsys1">
          <ssl-tls-service-profile>
            <entry name="tls">
              <protocol-settings>
                <min-version>tls1-2</min-version>
                <post-quantum-cryptography>
                  <keyxchg-algo-x25519-mlkem768>yes</keyxchg-algo-x25519-mlkem768>
                </post-quantum-cryptography>
              </protocol-settings>
            </entry>
          </ssl-tls-service-profile>
        </entry>
      </vsys>
    </entry>
  </devices>
</config>
`

const smallDump = `3 mgt-config
4   mgt-config users
5     mgt-config users/admin
10 shared
11   shared certificate
12     shared certificate/web
14       shared certificate/web/public-key = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
17       shared certificate/web/private-key (encrypted)
21 devices
22   localhost.localdomain
23     network
24       network ike
25         network ike gateway
26           network ike gateway/branch 1
27             network ike gateway/branch 1/authentication
28               network ike gateway/branch 1/authentication pre-shared-key
29                 network ike gateway/branch 1/authentication pre-shared-key key (encrypted)
32             network ike gateway/branch 1/protocol
33               network ike gateway/branch 1/protocol version = "ikev2"
34               network ike gateway/branch 1/protocol ikev2
35                 network ike gateway/branch 1/protocol ikev2 pq-ppk
36                   network ike gateway/branch 1/protocol ikev2 pq-ppk enabled = "yes"
37                   network ike gateway/branch 1/protocol ikev2 pq-ppk keys
38                     network ike gateway/branch 1/protocol ikev2 pq-ppk keys/one
39                       network ike gateway/branch 1/protocol ikev2 pq-ppk keys/one/key (plaintext)
40                       network ike gateway/branch 1/protocol ikev2 pq-ppk keys/one/enabled = "yes"
51         network ike crypto-profiles
52           network ike crypto-profiles ike-crypto-profiles
53             network ike crypto-profiles ike-crypto-profiles/p
54               network ike crypto-profiles ike-crypto-profiles/p/encryption
55                 network ike crypto-profiles ike-crypto-profiles/p/encryption = "aes-256-gcm"
56                 network ike crypto-profiles ike-crypto-profiles/p/encryption = "aes-256-cbc"
58               network ike crypto-profiles ike-crypto-profiles/p/ake
58                 network ike crypto-profiles ike-crypto-profiles/p/ake ake-1
58                   network ike crypto-profiles ike-crypto-profiles/p/ake ake-1 = "ml-kem-768"
63       network tunnel
64         network tunnel global-protect-gateway
65           network tunnel global-protect-gateway/gp
69     vsys
70       vsys/vsys1
71         vsys/vsys1/ssl-tls-service-profile
72           vsys/vsys1/ssl-tls-service-profile/tls
73             vsys/vsys1/ssl-tls-service-profile/tls/protocol-settings
74               vsys/vsys1/ssl-tls-service-profile/tls/protocol-settings min-version = "tls1-2"
75               vsys/vsys1/ssl-tls-service-profile/tls/protocol-settings post-quantum-cryptography
76                 vsys/vsys1/ssl-tls-service-profile/tls/protocol-settings post-quantum-cryptography keyxchg-algo-x25519-mlkem768 = "yes"
`

// dump writes what was kept, one line for each element.
func dump(n *Node) string {
	var b strings.Builder
	var walk func(n *Node, indent string)
	walk = func(n *Node, indent string) {
		for _, c := range n.Children {
			fmt.Fprintf(&b, "%d %s", c.Line, indent)
			switch {
			case c.Path != "":
				b.WriteString(c.Path)
			case c.Name == entry:
				b.WriteString(c.Entry)
			default:
				b.WriteString(c.Name)
			}
			if c.Text != "" {
				fmt.Fprintf(&b, " = %q", c.Text)
			}
			if c.Form != "" {
				fmt.Fprintf(&b, " (%s)", c.Form)
			}
			b.WriteByte('\n')
			walk(c, indent+"  ")
		}
	}
	walk(n, "")
	return b.String()
}

func parse(t *testing.T, text string) *Config {
	t.Helper()
	cfg, err := Parse(strings.NewReader(text), "fw.xml")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return cfg
}

// device wraps the inside of a device entry in a complete configuration that
// starts on line 1.
func device(inside string) string {
	return `<config version="11.2.0"><devices><entry name="localhost.localdomain">` + inside + `</entry></devices></config>`
}

func TestParse_KeepsOnlyTheListedPaths(t *testing.T) {
	cfg := parse(t, small)
	got := dump(cfg.Root)
	if got != smallDump {
		t.Errorf("kept:\n%s\nwant:\n%s", got, smallDump)
	}
	if strings.Contains(got, "c3ludGhldGlj") {
		t.Error("a secret was kept")
	}
	if strings.Contains(got, "192.0.2.1") {
		t.Error("the address of a peer was kept")
	}
	if len(cfg.Warnings) != 0 {
		t.Errorf("warnings: %v", cfg.Warnings)
	}
	if cfg.Line != 2 || cfg.Version != "11.2.0" || cfg.Detail != "11.2.7" {
		t.Errorf("line %d, version %q, detail %q", cfg.Line, cfg.Version, cfg.Detail)
	}
}

// TestParse_SameFromAnyWrapping reads one configuration the ways it can be
// stored: with other line ends, a byte order mark, blank lines before it, and
// inside an answer of the XML API.
func TestParse_SameFromAnyWrapping(t *testing.T) {
	body := small[strings.Index(small, "<config"):]
	for name, c := range map[string]struct {
		text  string
		lines int // that the elements move down
	}{
		"CRLF":               {strings.ReplaceAll(small, "\n", "\r\n"), 0},
		"byte order mark":    {"\uFEFF" + small, 0},
		"blank lines":        {"\n \r\n" + small, 2},
		"no declaration":     {body, -1},
		"API":                {"<response status=\"success\"><result>" + body + "</result></response>", -1},
		"API without result": {"<response status=\"success\">\n" + body + "</response>", 0},
		"comments":           {"<!-- a -->\n" + body + "<!-- b -->", 0},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := parse(t, c.text)
			want := regexp.MustCompile(`(?m)^\d+`).ReplaceAllStringFunc(smallDump, func(n string) string {
				var line int
				fmt.Sscan(n, &line)
				return fmt.Sprint(line + c.lines)
			})
			if got := dump(cfg.Root); got != want {
				t.Errorf("kept:\n%s\nwant:\n%s", got, want)
			}
			if len(cfg.Warnings) != 0 {
				t.Errorf("warnings: %v", cfg.Warnings)
			}
		})
	}
}

func TestParse_Repeated(t *testing.T) {
	cfg := parse(t, device(`<network><ike><gateway>
<entry name="a"><protocol><version>ikev1</version></protocol></entry>
<entry name="a"><protocol><version>ikev2</version></protocol></entry>
</gateway></ike></network>
<network><ike><gateway>
<entry name="b"><protocol><version>ikev1</version>
<version>ikev2</version></protocol></entry>
</gateway></ike></network>`))
	want := `1 devices
1   localhost.localdomain
1     network
1       network ike
1         network ike gateway
2           network ike gateway/a
2             network ike gateway/a/protocol
2               network ike gateway/a/protocol version = "ikev1"
3           network ike gateway/a
3             network ike gateway/a/protocol
3               network ike gateway/a/protocol version = "ikev2"
6           network ike gateway/b
6             network ike gateway/b/protocol
7               network ike gateway/b/protocol version = "ikev2"
`
	if got := dump(cfg.Root); got != want {
		t.Errorf("kept:\n%s\nwant:\n%s", got, want)
	}
	var got []string
	for _, w := range cfg.Warnings {
		got = append(got, fmt.Sprintf("%s:%d %s %s: %s", w.Ev.Location, w.Ev.Line, w.Ev.Symbol, w.Code, w.Message))
	}
	wantWarnings := []string{
		"fw.xml:3 network ike gateway/a duplicate-entry: network ike gateway/a is in the file more than once (before on line 2); every copy is kept, and a setting that names it means the last one",
		"fw.xml:7 network ike gateway/b/protocol version duplicate-setting: network ike gateway/b/protocol version is set more than once (before on line 6); the last one is used",
	}
	if !slices.Equal(got, wantWarnings) {
		t.Errorf("warnings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(wantWarnings, "\n"))
	}
}

func TestParse_Text(t *testing.T) {
	version := func(xml string) string {
		t.Helper()
		cfg := parse(t, device(`<network><ike><gateway><entry name="a"><protocol><version>`+xml+`</version></protocol></entry></gateway></ike></network>`))
		return cfg.Device("network/ike/gateway/*")[0].Get("protocol/version").Text
	}
	for xml, want := range map[string]string{
		"ikev2":                       "ikev2",
		"\n  ikev2\n  ":               "ikev2",
		"<![CDATA[ikev2]]>":           "ikev2",
		"ike<!-- x -->v2":             "ikev2",
		"a &amp; &#98;":               "a & b",
		"ikev2<other>text</other>":    "ikev2",
		"<other>ikev1</other> ikev2 ": "ikev2",
		"":                            "",
	} {
		if got := version(xml); got != want {
			t.Errorf("text of %q is %q, want %q", xml, got, want)
		}
	}
}

// TestParse_Odd: a setting or a list that does not have the form that PAN-OS
// writes is marked, so that nobody takes it for one that is not set.
func TestParse_Odd(t *testing.T) {
	const odd = "(odd)"
	show := func(nodes ...*Node) string {
		var out []string
		for _, n := range nodes {
			if n.Odd {
				out = append(out, n.Name+odd)
			} else {
				out = append(out, n.Text)
			}
		}
		return strings.Join(out, " ")
	}
	profiles := func(kind, group string) *Node {
		t.Helper()
		cfg := parse(t, device(`<network><ike><crypto-profiles><`+kind+`><entry name="p"><dh-group>`+group+`</dh-group></entry></`+kind+`></crypto-profiles></ike></network>`))
		return cfg.Device("network/ike/crypto-profiles/" + kind + "/*")[0]
	}
	for group, want := range map[string]string{
		`<member>group14</member><member>group2</member>`: "group14 group2",
		``:                                    "",
		"\n  <!-- none -->\n":                 "",
		`group14`:                             "dh-group" + odd,
		`<group14/>`:                          "dh-group" + odd,
		`<entry name="group14"/>`:             "dh-group" + odd,
		`<member>group14</member> and group2`: "dh-group" + odd + " group14",
		`<member><x>group14</x></member>`:     "member" + odd,
	} {
		if got := show(profiles("ike-crypto-profiles", group).Members("dh-group")...); got != want {
			t.Errorf("list %q: %q, want %q", group, got, want)
		}
	}
	for group, want := range map[string]string{
		`group14`: "group14", ``: "", " <!-- the default --> ": "",
		`<member>group14</member>`: "dh-group" + odd, `group14<x/>`: "dh-group" + odd,
	} {
		if got := show(profiles("ipsec-crypto-profiles", group).Get("dh-group")); got != want {
			t.Errorf("setting %q: %q, want %q", group, got, want)
		}
	}
}

func TestParse_SecretForms(t *testing.T) {
	const begin, end = "-----BEGIN ", "-----"
	for text, want := range map[string]Form{
		"":                           Empty,
		"\n   \n":                    Empty,
		"-AQ==" + secret:             Encrypted,
		"  -Ag==" + secret:           Encrypted,
		"-AQ==":                      Plaintext, // nothing encrypted follows
		"********":                   Masked,
		secret:                       Plaintext,
		"$" + secret:                 Plaintext,
		"<![CDATA[" + secret + "]]>": Plaintext,
		begin + "PRIVATE KEY" + end + "\n" + secret:                                                    "plaintext-pem",
		begin + "ENCRYPTED PRIVATE KEY" + end + "\n" + secret:                                          "encrypted-pem",
		begin + "RSA PRIVATE KEY" + end + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC\n" + secret: "encrypted-pem",
		begin + "RSA PRIVATE KEY" + end + "\n" + secret:                                                "plaintext-pem",
		begin + "OPENSSH PRIVATE KEY" + end + "\n" + secret:                                            "pem-encryption-unknown",
		begin + "NOTHING" + end + "\n" + secret:                                                        Plaintext,
	} {
		cfg := parse(t, device(`<vsys><entry name="vsys1"><certificate><entry name="c"><private-key>`+text+`</private-key></entry></certificate></entry></vsys>`))
		n := cfg.Vsys()[0].Entries("certificate")[0].Get("private-key")
		if n.Form != want || n.Text != "" {
			t.Errorf("a secret starting with %.24q has form %q and text %q, want form %q and no text", text, n.Form, n.Text, want)
		}
	}
}

// TestParse_WrongInput gives files that are often mistaken for a
// configuration, and damaged ones. The error must say what is wrong and never
// quote the file.
func TestParse_WrongInput(t *testing.T) {
	const export = "export the configuration as XML (Device > Setup > Operations > Export named configuration snapshot)"
	const malformed = "this is not well-formed XML (a tag, or a character such as & or <, is wrong)"
	const cutOff = "the file ends in the middle of the configuration, so it is incomplete"
	for name, c := range map[string]struct{ text, want string }{
		"empty":                     {"", "the file is empty"},
		"blank":                     {" \n\r\n\t", "the file is empty"},
		"only a BOM":                {"\uFEFF", "the file is empty"},
		"FortiOS":                   {"#config-version=FGVMH6-7.6.7-FW-build3704-260601:opmode=0:vdom=0\n" + secret, "this is a FortiOS backup, not a PAN-OS configuration"},
		"set commands":              {"set network ike gateway a authentication pre-shared-key key " + secret, "these are set commands, not XML; " + export},
		"braces":                    {"config {\n key " + secret, "this is not a PAN-OS configuration, because it does not start with an XML element; " + export + ". From captured CLI output, remove the prompt and the command line before the XML"},
		"prompt":                    {"admin@fw> show config merged\n<config>" + secret, "this is not a PAN-OS configuration, because it does not start with an XML element; " + export + ". From captured CLI output, remove the prompt and the command line before the XML"},
		"gzip":                      {"\x1f\x8b\x08" + secret, "this is a compressed file, such as a device state bundle; unpack it and use the running configuration inside, or " + export},
		"zip":                       {"PK\x03\x04" + secret, "this is a compressed file, such as a device state bundle; unpack it and use the running configuration inside, or " + export},
		"UTF-16 LE":                 {"\xff\xfe<\x00c\x00", "the file is UTF-16; save it as UTF-8"},
		"UTF-16 BE":                 {"\xfe\xff\x00<\x00c", "the file is UTF-16; save it as UTF-8"},
		"UTF-16 no mark":            {"<\x00c\x00o\x00", "the file is UTF-16; save it as UTF-8"},
		"other encoding":            {`<?xml version="1.0" encoding="ISO-8859-1"?>` + small[22:], "line 1: the file is not UTF-8; save it as UTF-8"},
		"invalid UTF-8":             {device("<network>\n\xff\xfe</network>"), "line 2: " + malformed},
		"web page":                  {"<!DOCTYPE html>\n<html>" + secret, "line 1: this is not a PAN-OS configuration, because it has a document type declaration"},
		"entity":                    {`<!DOCTYPE config [<!ENTITY a "` + secret + `">]><config>&a;</config>`, "line 1: this is not a PAN-OS configuration, because it has a document type declaration"},
		"other XML":                 {"<html><body>" + secret, "line 1: this is not a PAN-OS configuration, because its outer element is not <config>"},
		"API error":                 {`<response status="error" code="403"><result><msg>` + secret + `</msg></result></response>`, "line 1: this is an error message of the XML API, not a configuration"},
		"API other answer":          {`<response status="success"><result><system>` + secret + `</system></result></response>`, "the file has no <config> element; export the whole configuration"},
		"no element":                {`<?xml version="1.0"?><!-- ` + secret + ` -->`, "the file has no <config> element; export the whole configuration"},
		"no devices":                {"<config><shared/></config>", "the configuration has no <devices> part, so it is incomplete"},
		"empty devices":             {"<config><devices/></config>", "the configuration has no <devices> part, so it is incomplete"},
		"cut off":                   {small[:strings.Index(small, "</keys>")], "line 42: " + cutOff},
		"cut off in a tag":          {small[:strings.Index(small, "</keys>")+3], "line 42: " + cutOff},
		"cut off in the API answer": {"<response><result>" + device("") + "</result>", "line 1: " + cutOff},
		"wrong end tag":             {device("<network>\n<a>" + secret + "</b></network>"), "line 2: " + malformed},
		"unescaped &":               {device("<network>\n<a>" + secret + "&" + secret + "</a></network>"), "line 2: " + malformed},
		"placeholder":               {device("<network>\n<ip><MY-" + secret + "></ip></network>"), "line 2: " + malformed},
		"second config":             {device("") + "\n" + device(""), "line 2: the file holds a second configuration; use one file for each firewall"},
		"two in an answer":          {"<response><result>" + device("") + "\n" + device("") + "</result></response>", "line 2: the file holds a second configuration; use one file for each firewall"},
		"device group":              {device(`<device-group><entry name="a"/></device-group>`), "this is the configuration of a Panorama management server (it has device groups or templates), which is not supported yet; use the configuration of each firewall instead, on a managed firewall the output of show config merged"},
		"template":                  {device(`<template><entry name="a"><config/></entry></template>`), "this is the configuration of a Panorama management server (it has device groups or templates), which is not supported yet; use the configuration of each firewall instead, on a managed firewall the output of show config merged"},
		"too deep":                  {device(strings.Repeat("<a>", 198) + strings.Repeat("</a>", 198)), "line 1: the elements are nested more than 200 deep"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Parse(strings.NewReader(c.text), "fw.xml")
			if err == nil {
				t.Fatalf("no error; kept:\n%s", dump(cfg.Root))
			}
			if err.Error() != c.want {
				t.Errorf("error %q, want %q", err, c.want)
			}
		})
	}
}

func TestParse_Accepted(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		warn string // the code of the one warning, if any
	}{
		"deep":                 {device(strings.Repeat("<a>", 197) + strings.Repeat("</a>", 197)), ""},
		"empty device groups":  {device("<device-group/><template></template>"), ""},
		"prompt after it":      {device("") + "\nadmin@fw> ", "unexpected-content"},
		"element after it":     {device("") + "<a>x</a><b/>", "unexpected-content"},
		"broken text after it": {device("") + "\n<<< &", "unexpected-content"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := parse(t, c.text)
			var codes []string
			for _, w := range cfg.Warnings {
				codes = append(codes, w.Code)
			}
			if got := strings.Join(codes, " "); got != c.warn {
				t.Errorf("warnings %q, want %q", got, c.warn)
			}
		})
	}
}

// TestParse_RepeatedGroup: a group can be in the file any number of times, and
// what it has more than once is found each time.
func TestParse_RepeatedGroup(t *testing.T) {
	cfg := parse(t, device(`<network>`+strings.Repeat(`<ike><gateway><entry name="a"/></gateway></ike>`, 4)+`</network>`))
	if got := len(cfg.Device("network/ike/gateway/*")); got != 4 || len(cfg.Device("network/ike/gateway")) != 1 {
		t.Errorf("%d gateways, want 4 in one table", got)
	}
	if len(cfg.Warnings) != 3 {
		t.Errorf("%d warnings, want 3: %v", len(cfg.Warnings), cfg.Warnings)
	}
}

// TestParse_RepeatedGroupsScale: repeating a group must not go through all of
// its elements each time, or a small file could keep the reader busy for hours.
func TestParse_RepeatedGroupsScale(t *testing.T) {
	allocated := func(n int) uint64 {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `<gateway><entry name="g%d"/></gateway>`, i)
		}
		text := device("<network><ike>" + b.String() + "</ike></network>")
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		parse(t, text)
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	allocated(10) // what is allocated once
	if small, large := allocated(500), allocated(2000); large > 6*small {
		t.Errorf("four times the groups need %.1f times the memory, want about 4", float64(large)/float64(small))
	}
}

func TestParse_LongNames(t *testing.T) {
	gateway := func(n int) string {
		return device(`<network><ike><gateway><entry name="` + strings.Repeat("a", n) + `"/></gateway></ike></network>`)
	}
	parse(t, gateway(255))
	group := strings.Repeat("a", 256)
	for name, text := range map[string]string{
		"entry": gateway(256),
		"element": device(`<vsys><entry name="v"><ssl-tls-service-profile><entry name="p"><protocol-settings><post-quantum-cryptography><` +
			group + `>yes</` + group + `></post-quantum-cryptography></protocol-settings></entry></ssl-tls-service-profile></entry></vsys>`),
	} {
		_, err := Parse(strings.NewReader(text), "fw.xml")
		if err == nil || err.Error() != "line 1: a name is longer than 255 characters, the most that cbom-netscan reads" {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

func TestParse_RepeatLimit(t *testing.T) {
	defer func(n int) { maxRepeated = n }(maxRepeated)
	text := device(`<network><ike><gateway><entry name="a">` + strings.Repeat("<disabled>no</disabled>", 4) + `</entry></gateway></ike></network>`)
	maxRepeated = 3
	parse(t, text)
	maxRepeated--
	_, err := Parse(strings.NewReader(text), "fw.xml")
	if err == nil || err.Error() != "line 1: the configuration has more than 2 settings and entries that are in it more than once" {
		t.Errorf("error %v", err)
	}
}

func TestParse_NodeLimit(t *testing.T) {
	defer func(n int) { maxNodes = n }(maxNodes)
	text := device(`<network><ike><crypto-profiles><ike-crypto-profiles><entry name="a"><hash>` +
		strings.Repeat("<member>sha1</member>", 10) + `</hash></entry></ike-crypto-profiles></crypto-profiles></ike></network>`)
	maxNodes = 18 // the groups count too
	parse(t, text)
	maxNodes--
	_, err := Parse(strings.NewReader(text), "fw.xml")
	if err == nil || err.Error() != "line 1: the configuration has more than 17 settings that would have to be kept" {
		t.Errorf("error %v", err)
	}
}

type failing struct{ after io.Reader }

var errDisk = errors.New("the disk failed")

func (f failing) Read(b []byte) (int, error) {
	n, err := f.after.Read(b)
	if err != nil {
		err = errDisk
	}
	return n, err
}

func TestParse_ReadError(t *testing.T) {
	for _, text := range []string{"", "  ", "<con", small[:400]} {
		if _, err := Parse(failing{strings.NewReader(text)}, "fw.xml"); !errors.Is(err, errDisk) {
			t.Errorf("after %d bytes: error %v, want the reader's own", len(text), err)
		}
	}
}

// TestParse_Template: the mark of a setting that a template of Panorama set
// counts wherever it is, also on what is not kept.
func TestParse_Template(t *testing.T) {
	for config, want := range map[string]bool{
		``:                                    false,
		`<network><ike src="tpl"/></network>`: true,
		`<deviceconfig><system><hostname src="tpl">fw</hostname><timezone>UTC</timezone></system></deviceconfig><network><ike/></network>`: true,
		`<deviceconfig><system><hostname ptpl="branches" src="tpl">fw</hostname></system></deviceconfig>`:                                  true,
		`<network><ike><gateway><entry name="a"><protocol><version src="tpl">ikev2</version></protocol></entry></gateway></ike></network>`: true,
		`<network><ike><gateway><entry name="tpl"><protocol><version>tpl</version></protocol></entry></gateway></ike></network>`:           false,
		`<deviceconfig><system src="dg" ptpl="tpl"><hostname loc="tpl">fw</hostname></system></deviceconfig>`:                              false,
		`<deviceconfig><system><comment>&lt;a src="tpl"/></comment></system></deviceconfig>`:                                               false,
	} {
		if got := parse(t, device(config)).Template; got != want {
			t.Errorf("%s: %v, want %v", config, got, want)
		}
	}
}

func TestFirmware(t *testing.T) {
	for _, c := range []struct{ attrs, firmware, branch string }{
		{`version="11.2.0" detail-version="11.2.7"`, "11.2.7", "11.2"},
		{`version="11.2.0" detail-version="11.2.7-h4"`, "11.2.7-h4", "11.2"},
		{`version="10.1.0"`, "10.1", "10.1"},
		{`version="10.2.3"`, "10.2.3", "10.2"},
		{`detail-version="12.1.2"`, "12.1.2", "12.1"},
		{`version="${config_version}" detail-version="${detail_version}"`, "", ""},
		{`version="11.2.0" detail-version="` + secret + `"`, "11.2", "11.2"},
		{`version="11"`, "", ""},
		{``, "", ""},
	} {
		cfg := parse(t, strings.Replace(device(""), `version="11.2.0"`, c.attrs, 1))
		if cfg.Firmware() != c.firmware || cfg.Branch() != c.branch {
			t.Errorf("%s: firmware %q, branch %q, want %q, %q", c.attrs, cfg.Firmware(), cfg.Branch(), c.firmware, c.branch)
		}
	}
}

func TestLookups(t *testing.T) {
	cfg := parse(t, small)
	gw := cfg.Device("network/ike/gateway/*")
	if len(gw) != 1 || gw[0].Entry != "branch 1" {
		t.Fatalf("gateways: %v", gw)
	}
	if n := gw[0].Get("protocol/ikev2/pq-ppk/enabled"); n == nil || n.Text != "yes" {
		t.Errorf("pq-ppk enabled: %v", n)
	}
	if n := gw[0].Get("protocol/ikev1/exchange-mode"); n != nil {
		t.Errorf("exchange-mode: %v", n)
	}
	if n := gw[0].Entries("protocol/ikev2/pq-ppk/keys"); len(n) != 1 || n[0].Entry != "one" {
		t.Errorf("keys: %v", n)
	}
	p := cfg.Device("network/ike/crypto-profiles/ike-crypto-profiles/*")[0]
	if n := p.Members("encryption"); len(n) != 2 || n[1].Text != "aes-256-cbc" {
		t.Errorf("encryption: %v", n)
	}
	if n := p.Members("hash"); n != nil {
		t.Errorf("hash: %v", n)
	}
	if n := (*Node)(nil).Entries("a/b"); n != nil {
		t.Errorf("entries of nothing: %v", n)
	}
	if n := cfg.Find("shared/certificate/*"); len(n) != 1 || n[0].Entry != "web" {
		t.Errorf("certificates: %v", n)
	}
	for _, s := range slices.Concat(NotRead, NotReadSettings) {
		found := false
		for _, pattern := range s.Paths {
			for _, path := range expand(pattern) {
				found = found || len(cfg.Find(path)) > 0
			}
		}
		if want := s.Name == "network tunnel global-protect-gateway"; cfg.Has(s) != want || found != want {
			t.Errorf("%s: in the file = %v, and found = %v, want %v", s.Name, cfg.Has(s), found, want)
		}
	}
}

// TestSections: each path of a part that is not read is noticed as that part,
// and as no other.
func TestSections(t *testing.T) {
	sections := slices.Concat(NotRead, NotReadSettings)
	for _, s := range sections {
		for _, pattern := range s.Paths {
			for _, path := range expand(pattern) {
				start, end := "", ""
				for name := range strings.SplitSeq(path, "/") {
					tag := name
					if name == "*" {
						name, tag = entry, entry+` name="x"`
					}
					start, end = start+"<"+tag+">", "</"+name+">"+end
				}
				start += "<x>y</x>"
				cfg := parse(t, strings.Replace(device(""), "<devices>", start+end+"<devices>", 1))
				for _, other := range sections {
					if got := cfg.Has(other); got != (other.Name == s.Name) {
						t.Errorf("%s: the file has %s = %v", path, other.Name, got)
					}
				}
			}
		}
	}
}

// TestRules checks the list of kept paths itself: what is kept of an element
// must not depend on the order of the list.
func TestRules(t *testing.T) {
	kinds := map[string]string{}
	for _, pattern := range kept {
		for _, path := range expand(pattern) {
			name, kind := strings.TrimRight(path, "!?"), strings.TrimLeft(path, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-/*+")
			if old, ok := kinds[name]; ok && old != kind {
				t.Errorf("%s is kept in two ways", name)
			}
			kinds[name] = kind
		}
	}
	for a := range kinds {
		for b, kind := range kinds {
			if rest, ok := strings.CutPrefix(a, b); ok && strings.HasPrefix(rest, "/") {
				t.Errorf("%s is below %s, of which only %q is kept", a, b, kind)
			}
		}
	}
	for _, name := range []string{"key", "private-key", "password", "phash", "secret"} {
		for path, kind := range kinds {
			if strings.HasSuffix(path, "/"+name) && kind != "!" {
				t.Errorf("%s holds a secret but is not marked as one", path)
			}
		}
	}
}

func TestExpand(t *testing.T) {
	for pattern, want := range map[string]string{
		"a/b":            "a/b",
		"a/{b,c}":        "a/b a/c",
		"{a,b/c}/{d,e}?": "a/d? a/e? b/c/d? b/c/e?",
		"a/{b,c-{1,2}}":  "a/b a/c-1 a/c-2",
	} {
		if got := strings.Join(expand(pattern), " "); got != want {
			t.Errorf("expand(%q) = %q, want %q", pattern, got, want)
		}
	}
}

// messageRE matches every error of Parse, so that the fuzz test notices one
// that quotes the file.
var messageRE = regexp.MustCompile(`^(line \d+: )?[a-zA-Z0-9 ,.;:()<>&/'-]*$`)

func FuzzParse(f *testing.F) {
	f.Add(small)
	f.Add(device(""))
	f.Add("<response><result>" + device("") + "</result></response>")
	f.Add("<config><devices><entry name=\"\xff\"/></devices></config>")
	f.Add("set a b")
	f.Fuzz(func(t *testing.T, text string) {
		cfg, err := Parse(strings.NewReader(text), "fw.xml")
		if err != nil {
			if !messageRE.MatchString(err.Error()) {
				t.Errorf("unexpected characters in %q", err)
			}
			return
		}
		lines := strings.Count(text, "\n") + 1
		var walk func(n *Node, r *rule)
		walk = func(n *Node, r *rule) {
			if n.Line < 1 || n.Line > lines {
				t.Errorf("%s is on line %d of %d", n.Path, n.Line, lines)
			}
			if r.keep != keepText && n.Text != "" {
				t.Errorf("the text of %s was kept", n.Path)
			}
			if (r.keep == keepSecret) != (n.Form != "") {
				t.Errorf("%s has form %q", n.Path, n.Form)
			}
			for _, c := range n.Children {
				walk(c, r.below(c.Name))
			}
		}
		walk(cfg.Root, rules)
	})
}
