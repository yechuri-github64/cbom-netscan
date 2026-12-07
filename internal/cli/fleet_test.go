// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fleetDir makes a directory with two CBOMs, a broken one, and a file that
// is not a CBOM.
func fleetDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range map[string]string{
		"fw01.cdx.json": "../../pkg/testdata/golden/fortios-certs-sslvpn-7.6.cdx.json",
		"fw02.cdx.json": "../../pkg/testdata/golden/fortios-ipsec-multivdom-7.6.cdx.json",
	} {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, name), string(data))
	}
	writeFile(t, filepath.Join(dir, "broken.cdx.json"), "{")
	writeFile(t, filepath.Join(dir, "notes.txt"), "not a CBOM")
	return dir
}

// A directory stands for its .cdx.json files; a broken CBOM is listed, the
// others are summarised, and the exit status says that one was not read.
func TestFleet_DirectoryWithABrokenCBOM(t *testing.T) {
	dir := fleetDir(t)
	out := filepath.Join(t.TempDir(), "fleet.csv")
	_, stderr, err := run(t, "fleet", "-f", "csv", dir, "-o", out)
	if err == nil || !strings.Contains(err.Error(), "1 of 3 CBOMs could not be read") {
		t.Fatalf("err = %v, want 1 of 3 not read", err)
	}
	if !strings.Contains(stderr, "broken.cdx.json: not read") {
		t.Errorf("stderr = %q, want the broken CBOM named", stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(bytes.NewReader(data)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	devices := map[string]int{}
	var brokenVerdict string
	for _, r := range recs[1:] {
		devices[filepath.Base(r[0])]++
		if filepath.Base(r[0]) == "broken.cdx.json" {
			brokenVerdict = r[5]
		}
	}
	if devices["fw01.cdx.json"] != 7 || devices["fw02.cdx.json"] == 0 || devices["broken.cdx.json"] != 1 || len(devices) != 3 || brokenVerdict != "not-read" {
		t.Errorf("rows per device = %v (broken: %q), want 7 for fw01, some for fw02, one not-read row for broken", devices, brokenVerdict)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v (%v), want 0600", info.Mode().Perm(), err)
		}
	}
}

func TestFleet_Markdown(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "")
	dir := fleetDir(t)
	if err := os.Remove(filepath.Join(dir, "broken.cdx.json")); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := run(t, "fleet", "--reproducible", dir)
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	for _, want := range []string{"# Fleet summary", "| CBOMs | 2 read |", "## Totals", "| IPsec phase 1 (IKE) |", "fw01.cdx.json"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("summary lacks %q", want)
		}
	}
	if strings.Contains(stdout, "| Assessed |") {
		t.Error("--reproducible without SOURCE_DATE_EPOCH still records a time")
	}
}

// A file named twice, directly and through its directory, counts once; a
// symbolic link to a CBOM counts.
func TestFleet_DuplicatesAndLinks(t *testing.T) {
	dir := fleetDir(t)
	if err := os.Remove(filepath.Join(dir, "broken.cdx.json")); err != nil {
		t.Fatal(err)
	}
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, "fw01.cdx.json"), filepath.Join(linked, "latest.cdx.json")); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	stdout, stderr, err := run(t, "fleet", "-f", "csv", dir, filepath.Join(dir, "fw01.cdx.json"), linked)
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	recs, err := csv.NewReader(strings.NewReader(stdout)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	devices := map[string]int{}
	for _, r := range recs[1:] {
		devices[filepath.Base(r[0])]++
	}
	if devices["fw01.cdx.json"] != 7 || devices["latest.cdx.json"] != 7 {
		t.Errorf("rows per device = %v, want fw01 once (7 rows) and the link (7 rows)", devices)
	}
}

func TestFleet_Refusals(t *testing.T) {
	empty := t.TempDir()
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"fleet", empty}, "no files ending in .cdx.json"},
		{[]string{"fleet", "-"}, "not standard input"},
		{[]string{"fleet", "-f", "json", empty}, "--format must be markdown or csv"},
		{[]string{"fleet", filepath.Join(empty, "missing.cdx.json")}, "missing.cdx.json"},
	} {
		if _, _, err := run(t, c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: err = %v, want %q", c.args, err, c.want)
		}
	}
}
