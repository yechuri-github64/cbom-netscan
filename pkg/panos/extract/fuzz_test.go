// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract_test

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/emit/cdx16"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/extract"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// secretsRE matches the elements of the seeds that hold secrets.
var secretsRE = regexp.MustCompile(`<(bind-password|key|phash|private-key|snmp-community-string)>[^<]*</`)

// FuzzExtract gives the extractor configurations with anything in them. It
// must not panic, must always give the same CBOM for the same file, and must
// not let a secret through.
func FuzzExtract(f *testing.F) {
	// Small seeds, since the fuzzer needs long for big ones.
	f.Add(firewall("12.1.4",
		"network ike gateway/gw/authentication pre-shared-key key = "+encrypted,
		"network ike gateway/gw/protocol version = ikev2",
		"network ike gateway/gw/protocol ikev2 ike-crypto-profile = p",
		"network ike gateway/gw/protocol ikev2 pq-kem enable = yes",
		"network ike gateway/gw/protocol ikev2 pq-ppk enabled = yes",
		"network ike gateway/gw/protocol ikev2 pq-ppk keys/k/key = "+encrypted,
		"network ike crypto-profiles ike-crypto-profiles/p/ake ake-1 = [ ml-kem-768 none ]"))
	f.Add(firewall("11.2",
		"network ike gateway/gw/authentication certificate local-certificate name = c",
		"network ike gateway/gw/protocol version = ikev2-preferred",
		"network ike gateway/gw/protocol ikev1 exchange-mode = aggressive",
		"network tunnel ipsec/t/auto-key ike-gateway/gw = ",
		"network tunnel ipsec/t/auto-key ipsec-crypto-profile = q",
		"network ike crypto-profiles ipsec-crypto-profiles/q/esp encryption = [ aes-256-gcm 3des ]",
		"network ike crypto-profiles ipsec-crypto-profiles/q/ake ake-1 = kyber-768"))
	f.Add(firewall("12.2.1",
		"deviceconfig system ssl-tls-service-profile = web",
		"vsys/vsys1/captive-portal enable-captive-portal = yes",
		"vsys/vsys1/global-protect global-protect-gateway/gp/ssl-tls-service-profile = web",
		"shared ssl-tls-service-profile/web/protocol-settings min-version = tls1-2",
		"shared ssl-tls-service-profile/web/protocol-settings max-version = tls1-3",
		"shared ssl-tls-service-profile/web/protocol-settings post-quantum-cryptography keyxchg-algo-x25519-mlkem768 = yes"))
	f.Add(firewall("10.2.9",
		"deviceconfig system ssh mgmt server-profile = s",
		"deviceconfig system ssh profiles mgmt-profiles server-profiles/s/kex = [ diffie-hellman-group14-sha1 ]",
		"deviceconfig system ssh profiles mgmt-profiles server-profiles/s/default-hostkey key-type ECDSA = 256",
		"shared certificate/c/private-key = "+encrypted,
		"shared certificate/c/public-key = "+certificate(f, "ed25519-self")))
	f.Fuzz(func(t *testing.T, text string) {
		cbom := func() []byte {
			cfg, err := tree.Parse(strings.NewReader(text), "fw.xml")
			if err != nil {
				return nil
			}
			inv := model.NewInventory()
			inv.Limits = model.Limits{Components: 1000, Evidence: 5000}
			meta := model.Meta{ToolVersion: "test", OmitTimestamp: true, SerialNumber: "urn:uuid:00000000-0000-5000-8000-000000000000",
				Properties: extract.Extract(cfg, "fw.xml", now, inv)}
			var b bytes.Buffer
			if err := (cdx16.Emitter{}).Emit(context.Background(), &b, inv, meta); err != nil {
				t.Fatal(err)
			}
			for _, w := range inv.Warnings {
				b.WriteString(w.Message)
			}
			return b.Bytes()
		}
		first := cbom()
		if !bytes.Equal(first, cbom()) {
			t.Error("the same file gives two different CBOMs")
		}
		// This is how the secrets of the seeds start. They can only be looked
		// for while none has moved to where a name or an option belongs.
		const synthetic = "c3ludGhldGlj"
		if !strings.Contains(secretsRE.ReplaceAllString(text, ""), synthetic) && bytes.Contains(first, []byte(synthetic)) {
			t.Error("a secret is in the CBOM or in a warning")
		}
	})
}
