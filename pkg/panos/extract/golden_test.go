// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/emit/cdx16"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/extract"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

var update = flag.Bool("update", false, "rewrite golden files")

// The golden files live in pkg/testdata/golden so CI validates them with
// cyclonedx-cli and TestGoldenCryptoAssetType checks their component types.
func TestGolden(t *testing.T) {
	for _, tc := range []struct {
		fixture  string
		warnings []string
	}{
		{"branch-10.2", []string{"section-not-inventoried", "disabled-not-inventoried"}},
		{"kyber-11.2", []string{"ake-not-enabled", "ake-not-enabled", "section-not-inventoried", "template-settings-missing"}},
		{"mlkem-12.1", nil},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			golden := filepath.Join("..", "..", "testdata", "golden", "panos-"+tc.fixture+".cdx.json")
			data, err := os.ReadFile(filepath.Join("testdata", tc.fixture+".xml"))
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := tree.Parse(bytes.NewReader(data), tc.fixture+".xml")
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(cfg.Warnings) > 0 {
				t.Errorf("the reader warns: %+v", cfg.Warnings)
			}
			// The serial number and the time are those of the panos command
			// with --reproducible, version "test" and SOURCE_DATE_EPOCH=1791676800.
			created := time.Unix(1791676800, 0).UTC()
			inv := model.NewInventory()
			meta := model.Meta{
				ToolVersion:  "test",
				Lifecycle:    "operations",
				Created:      created,
				SerialNumber: cdx16.ReproducibleSerial(sha256.Sum256(data), "test"),
				Properties:   extract.Extract(cfg, tc.fixture+".xml", created, inv),
			}
			(&result{t, inv, meta.Properties}).warnings(tc.warnings...)

			var buf bytes.Buffer
			if err := (cdx16.Emitter{}).Emit(context.Background(), &buf, inv, meta); err != nil {
				t.Fatalf("Emit: %v", err)
			}
			got := buf.Bytes()
			for _, s := range []string{"c3ludGhldGlj", "PRIVATE KEY", "BEGIN CERTIFICATE", "-AQ==", "192.0.2.", "198.51.100.", "203.0.113."} {
				if bytes.Contains(got, []byte(s)) {
					t.Errorf("the output has %q, which is a secret, a key or an address", s)
				}
			}
			if *update {
				if err := os.WriteFile(golden, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v (run with -update to create it)", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("the output differs from %s; run with -update and look at the difference", golden)
			}

			// Every line number is one of the file, and the line has the
			// element that the evidence is for.
			lines := strings.Split(string(data), "\n")
			for _, a := range inv.Assets {
				for _, ev := range a.Evidence {
					last := ev.Symbol[strings.LastIndexAny(ev.Symbol, " /")+1:]
					if ev.Line < 1 || ev.Line > len(lines) {
						t.Errorf("%s: no line %d", a.Name, ev.Line)
					} else if line := lines[ev.Line-1]; !strings.Contains(line, last) && !strings.Contains(line, "<member>") {
						t.Errorf("%s: line %s is %q, but the evidence is for %q", a.Name, strconv.Itoa(ev.Line), line, ev.Symbol)
					}
				}
			}
		})
	}
}
