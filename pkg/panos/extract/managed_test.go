// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract_test

import (
	"strings"
	"testing"
)

// TestManager: what manages the firewall. Every newer file has the group
// local-panorama, also one of a firewall that nothing manages.
func TestManager(t *testing.T) {
	const system = "deviceconfig system "
	for setting, want := range map[string]string{
		"panorama local-panorama":                                "",
		"panorama local-panorama panorama-server":                "",
		"panorama local-panorama panorama-server = 192.0.2.10":   "Panorama",
		"panorama local-panorama panorama-server-2 = 192.0.2.11": "Panorama",
		"panorama-server = panorama.example.com":                 "Panorama",
		"panorama-server-2 = 192.0.2.11":                         "Panorama",
		"panorama cloud-service":                                 "Strata Cloud Manager",
		"panorama cloud-service tcp-port = 443":                  "Strata Cloud Manager",
		"service disable-https = no":                             "",
	} {
		r := run(t, firewall("12.1.7", gatewayKey, ikev2, useProfile, strong, system+setting))
		templates, warnings := "no", []string{"template-settings-missing"}
		if want == "" {
			templates, warnings = "", nil
		}
		r.warnings(warnings...)
		if got := r.meta[prefix+"managed-by"]; got != want {
			t.Errorf("%s: managed by %q, want %q", setting, got, want)
		}
		if got := r.meta[prefix+"template-settings"]; got != templates {
			t.Errorf("%s: template-settings = %q, want %q", setting, got, templates)
		}
		for _, w := range r.inv.Warnings {
			if !strings.HasPrefix(w.Message, want+" manages this firewall") || strings.Contains(w.Message, "show config merged") != (want == "Panorama") {
				t.Errorf("%s: the warning is %q", setting, w.Message)
			}
		}
	}
}

// TestManagedFirewall: when something manages the firewall, a service that
// names no profile may have one all the same, so nothing is known about it.
// With settings that came from a template, the file has all there is.
func TestManagedFirewall(t *testing.T) {
	const portal = "vsys/vsys1/captive-portal enable-captive-portal = yes"
	for manager, setting := range map[string]string{
		"Panorama":             "deviceconfig system panorama local-panorama panorama-server = 192.0.2.10",
		"Strata Cloud Manager": "deviceconfig system panorama cloud-service",
	} {
		config := firewall("10.2.9", portal, setting)
		r := run(t, config)
		r.warnings("template-settings-missing")
		why := func(kind string) string {
			return "the file names no " + kind + " for it, but " + manager + " manages this firewall and can set one, which the file does not show"
		}
		for _, name := range []string{"PAN-OS admin HTTPS TLS", "PAN-OS Authentication Portal TLS"} {
			r.notKnown(name, why("SSL/TLS service profile"))
			r.props(name, map[string]string{"min-version:source": "unknown", "defaults-table": "",
				"ssl-tls-service-profile:source": "unknown", "ssl-tls-service-profile:unknown-reason": why("SSL/TLS service profile"), "certificate:unknown-reason": why("SSL/TLS service profile")})
		}
		r.notKnown("PAN-OS admin SSH", why("SSH service profile"))
		r.props("PAN-OS admin SSH", map[string]string{"kex:source": "unknown", "mac:source": "unknown", "ciphers:source": "unknown",
			"default-hostkey:source": "unknown", "default-hostkey:unknown-reason": why("SSH service profile")})

		r = run(t, strings.Replace(config, "<enable-captive-portal>", `<enable-captive-portal ptpl="branches" src="tpl">`, 1))
		r.warnings()
		if got := r.meta[prefix+"managed-by"] + ", " + r.meta[prefix+"template-settings"]; got != manager+", yes" {
			t.Errorf("managed by, settings of a template: %s", got)
		}
		same(t, r.versions("PAN-OS admin HTTPS")+"\n"+r.versions("PAN-OS Authentication Portal"), "1.0 1.1 1.2\n1.2")
		r.props("PAN-OS admin SSH", map[string]string{"kex:source": "default", "default-hostkey:value": "RSA 2048"})
	}

	// A profile that the file names is the one in use, managed or not.
	const managed = "deviceconfig system panorama local-panorama panorama-server = 192.0.2.10"
	r := run(t, firewall("12.1.7", managed, useTLS, settings+"min-version = tls1-3", useSSH, server+"kex = [ ecdh-sha2-nistp384 ]"))
	r.props("PAN-OS admin HTTPS TLS 1.3", map[string]string{"ssl-tls-service-profile:value": "tls", "min-version:source": "configured"})
	r.props("PAN-OS admin SSH", map[string]string{"kex:value": "ecdh-sha2-nistp384", "ciphers:source": "default"})

	// In PAN-OS 11.0 tls-mode takes the place of a profile, wherever it is set.
	const mode = "deviceconfig system tls-mode = tlsv1.3-only"
	r = run(t, firewall("11.0", managed, mode))
	r.props("PAN-OS admin HTTPS TLS 1.3", map[string]string{"min-version:source": "default"})
	r = run(t, firewall("11.1.4", managed, mode))
	r.notKnown("PAN-OS admin HTTPS TLS", "tls-mode is set, but Panorama can set an SSL/TLS service profile, which the file does not show, and which of the two applies is not documented")
}
