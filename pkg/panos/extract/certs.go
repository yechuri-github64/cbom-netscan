// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"fmt"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/internal/certinfo"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// certificates adds every certificate of the file, used or not. Of a private
// key, only its presence and form are recorded.
func (x *extractor) certificates(now time.Time) {
	for _, n := range x.cfg.Find("shared/certificate/*") {
		x.addCertificate(n, nil, now)
	}
	for _, vsys := range x.vsys {
		for _, n := range vsys.Entries("certificate") {
			x.addCertificate(n, vsys, now)
		}
	}
}

func (x *extractor) addCertificate(n, vsys *tree.Node, now time.Time) {
	if x.full() {
		return
	}
	e := certinfo.Entry{
		Name:  "PAN-OS certificate " + n.Entry + x.suffix(vsys),
		At:    x.at(n, ""),
		Field: model.Evidence{Location: x.loc, Symbol: n.Path + "/public-key"},
		Key:   x.privateKey(n.Get("private-key")),
	}
	if pem := n.Get("public-key"); pem != nil {
		e.PEM, e.Field = pem.Text, x.at(pem, "")
	}
	x.certs[n] = certinfo.Add(x.inv, e, now)
}

func (x *extractor) privateKey(n *tree.Node) *certinfo.PrivateKey {
	if n == nil || n.Form == tree.Empty {
		return nil
	}
	form := string(n.Form)
	key := &certinfo.PrivateKey{
		At:         x.at(n, ""),
		Properties: map[string]string{prefix + "private-key": "present", prefix + "private-key:form": form},
		Exposed:    certinfo.Exposed(form),
	}
	if n.Form == tree.Plaintext {
		key.Exposed = "is not encrypted"
	}
	return key
}

// suffix tells the components of several virtual systems apart. A firewall
// with one has none.
func (x *extractor) suffix(vsys *tree.Node) string {
	if vsys == nil || len(x.vsys) < 2 {
		return ""
	}
	return " (vsys " + vsys.Entry + ")"
}

// certificateNamed returns the components of the certificate that a setting
// names. A name that is not in the file gives a warning and nothing else. So
// does one that stands for several certificates, and the setting is unknown
// then: its name would say that the file does not have the certificate.
func (x *extractor) certificateNamed(user string, name *value, vsys *tree.Node) certinfo.Refs {
	n, _, several := x.find("certificate", name.text(), vsys)
	switch {
	case several:
		x.warnSeveral(user, "certificate", *name)
		*name = value{field: name.field, source: unknown, note: "several virtual systems have a certificate with the name that is set, and which one it means is not known"}
	case n == nil:
		x.warn("unknown-certificate", fmt.Sprintf("%s uses the certificate %q, which is not in the file", user, name.text()), name.at)
	}
	return x.certs[n]
}
