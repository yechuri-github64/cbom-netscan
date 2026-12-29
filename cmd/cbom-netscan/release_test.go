// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestReleaseToolchainMatchesGoMod: .goreleaser.yaml pins GOTOOLCHAIN for
// release builds; it must name the toolchain go.mod does, so a release is
// built with the Go version CI tests with.
func TestReleaseToolchainMatchesGoMod(t *testing.T) {
	read := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	mod := regexp.MustCompile(`(?m)^toolchain (go\S+)$`).FindStringSubmatch(read("../../go.mod"))
	rel := regexp.MustCompile(`(?m)^\s*- GOTOOLCHAIN=(go\S+)$`).FindStringSubmatch(read("../../.goreleaser.yaml"))
	if mod == nil || rel == nil {
		t.Fatalf("toolchain not found: go.mod %v, .goreleaser.yaml %v", mod, rel)
	}
	if mod[1] != rel[1] {
		t.Errorf(".goreleaser.yaml builds with GOTOOLCHAIN=%s, go.mod names %s", rel[1], mod[1])
	}
}

// TestReleaseArchiveFiles: GoReleaser stops when a file of the archives is
// missing, and by then the tag is pushed and cannot be moved. An archive must
// also have the pages the README sends a reader to for using the program: it
// may be unpacked where there is no network.
func TestReleaseArchiveFiles(t *testing.T) {
	read := func(path string) string {
		data, err := os.ReadFile("../../" + path)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	listed := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*- src: (\S+)$`).FindAllStringSubmatch(read(".goreleaser.yaml"), -1) {
		listed[m[1]] = true
		if _, err := os.Stat("../../" + m[1]); err != nil {
			t.Errorf(".goreleaser.yaml packs %s: %v", m[1], err)
		}
	}
	readme := read("README.md")
	for _, page := range []string{"docs/usage.md", "docs/install.md", "docs/verdicts.md", "docs/example/branch-fw01.conf"} {
		if !strings.Contains(readme, "]("+page+")") {
			t.Errorf("README.md no longer links to %s: is it still needed in the archives?", page)
		}
		if !listed[page] {
			t.Errorf(".goreleaser.yaml leaves %s out of the archives, but README.md links to it", page)
		}
	}
}
