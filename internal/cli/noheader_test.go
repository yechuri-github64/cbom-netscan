// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// protocolNames reads a CBOM file and returns its protocols' names.
func protocolNames(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components []struct {
			Name             string `json:"name"`
			CryptoProperties struct {
				AssetType string `json:"assetType"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &bom); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range bom.Components {
		if c.CryptoProperties.AssetType == "protocol" {
			names = append(names, c.Name)
		}
	}
	slices.Sort(names)
	return names
}

// A backup without its header lines stands in for show full-configuration
// output: --no-header reads it, finds the same protocols, and warns that the
// firmware version is unknown; without the flag it is refused with a
// message naming the flag.
func TestFortiOS_NoHeader(t *testing.T) {
	src := "../../pkg/fortios/extract/sslvpn/testdata/certs-sslvpn-7.6.conf"
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	for len(lines) > 0 && strings.HasPrefix(lines[0], "#") {
		lines = lines[1:]
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "full-configuration.txt")
	writeFile(t, in, strings.Join(lines, "\n"))

	if _, _, err := run(t, "fortios", in); err == nil || !strings.Contains(err.Error(), "needs --no-header") {
		t.Fatalf("without --no-header: err = %v, want a refusal naming the flag", err)
	}

	out := filepath.Join(dir, "out.cdx.json")
	_, stderr, err := run(t, "fortios", "--no-header", in, "-o", out)
	if err != nil {
		t.Fatalf("--no-header: %v\n%s", err, stderr)
	}
	if strings.Count(stderr, "[no-header]") != 1 || strings.Count(stderr, "[no-default-table]") != 1 || !strings.Contains(stderr, "the firmware version is unknown") {
		t.Errorf("stderr = %s\nwant one no-header and one no-default-table warning about the unknown firmware version", stderr)
	}
	want := filepath.Join(dir, "with-header.cdx.json")
	if _, stderr, err := run(t, "fortios", src, "-o", want); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	// The backup leaves admin-https-ssl-versions at its default, which no
	// table supplies without the firmware version: admin HTTPS is then one
	// protocol of unknown version. Real show full-configuration output sets it.
	w := slices.DeleteFunc(protocolNames(t, want), func(n string) bool { return strings.HasPrefix(n, "FortiOS admin HTTPS TLS 1.") })
	w = append(w, "FortiOS admin HTTPS TLS")
	slices.Sort(w)
	if got := protocolNames(t, out); !slices.Equal(got, w) {
		t.Errorf("protocols = %q, want %q", got, w)
	}
	// The header names the device; without it nothing is recorded rather
	// than guessed.
	device := []string{"model", "firmware", "build", "vdom-mode"}
	withHeader, without := metadataProps(t, want), metadataProps(t, out)
	for _, k := range device {
		if v := without["cbom-netscan:fortios:"+k]; v != "" {
			t.Errorf("--no-header CBOM records %s = %q, want nothing", k, v)
		}
	}
	for k, v := range map[string]string{"model": "FGVMH6", "firmware": "7.6.7", "build": "3704", "vdom-mode": "single"} {
		if got := withHeader["cbom-netscan:fortios:"+k]; got != v {
			t.Errorf("CBOM with header records %s = %q, want %q", k, got, v)
		}
	}
}

// metadataProps returns the metadata properties of the CBOM at path.
func metadataProps(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Metadata struct {
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, p := range doc.Metadata.Properties {
		m[p.Name] = p.Value
	}
	return m
}
