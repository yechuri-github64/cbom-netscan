// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestVersionCmd_text(t *testing.T) {
	cmd := newVersionCmd("v0.0.1", "abc1234", "2026-10-12")
	var buf bytes.Buffer
	cmd.SetOut(&buf)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	got := buf.String()
	for _, want := range []string{"v0.0.1", "abc1234", "2026-10-12"} {
		if !strings.Contains(got, want) {
			t.Errorf("output %q does not contain %q", got, want)
		}
	}
}

func TestVersionCmd_json(t *testing.T) {
	cmd := newVersionCmd("v0.0.1", "abc1234", "2026-10-12")
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	// Simulate passing --json on the command line.
	cmd.SetArgs([]string{"--json"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var got versionInfo
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("output is not valid JSON: %v\noutput: %s", err, buf.String())
	}
	if got.Version != "v0.0.1" {
		t.Errorf("version = %q, want %q", got.Version, "v0.0.1")
	}
	if got.Commit != "abc1234" {
		t.Errorf("commit = %q, want %q", got.Commit, "abc1234")
	}
	if got.Date != "2026-10-12" {
		t.Errorf("date = %q, want %q", got.Date, "2026-10-12")
	}
}

// runRoot runs the full command tree with args and returns stdout and the error.
func runRoot(t *testing.T, version, commit, date string, args ...string) (string, error) {
	t.Helper()
	root := newRootCmd(version, commit, date)
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(args)
	err := execute(root)
	return stdout.String(), err
}

// --version prints exactly what the version command prints, and the root
// help lists it without a shorthand.
func TestRootVersionFlag(t *testing.T) {
	want := "cbom-netscan v0.0.1 (commit abc1234, built 2026-10-12)\n"
	for _, args := range [][]string{{"version"}, {"--version"}} {
		got, err := runRoot(t, "v0.0.1", "abc1234", "2026-10-12", args...)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if got != want {
			t.Errorf("%v printed %q, want %q", args, got, want)
		}
	}
	help, err := runRoot(t, "v0.0.1", "abc1234", "2026-10-12", "--help")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(help, "--version") || strings.Contains(help, "-v, --version") {
		t.Errorf("root help should list --version without -v:\n%s", help)
	}
}

// -v is not a version shorthand: it often means verbose.
func TestRootVersionFlag_NoShorthand(t *testing.T) {
	out, err := runRoot(t, "v0.0.1", "abc1234", "2026-10-12", "-v")
	if err == nil || !strings.Contains(err.Error(), "unknown shorthand flag") {
		t.Fatalf("-v: err = %v, want an unknown shorthand flag error", err)
	}
	if strings.Contains(out, "v0.0.1") {
		t.Errorf("-v printed the version: %q", out)
	}
}

// Template syntax in a build value is printed as it is, not evaluated.
func TestRootVersionFlag_TemplateText(t *testing.T) {
	got, err := runRoot(t, "1.0-{{.Name}}", "c{{x", "d}}", "--version")
	if err != nil {
		t.Fatal(err)
	}
	if want := "cbom-netscan 1.0-{{.Name}} (commit c{{x, built d}})\n"; got != want {
		t.Errorf("--version printed %q, want %q", got, want)
	}
}
