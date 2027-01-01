// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// want is the expected verdict for one protocol of the verdict fixture.
type want struct {
	kex        string
	cat        int
	notes      []string
	fromPhase1 string
	auth       string
	authCat    int
	// local and remote, when set, are an IKE tunnel's two directions;
	// remoteHas is part of the peer side's reason.
	local, remote, remoteHas string
	// authNotes are the authentication notes; authHas is part of its reason.
	authNotes []string
	authHas   string
}

// The expected verdicts for testdata/pqc/verdicts.cdx.json, one per
// protocol (docs/proposals/assess.md §8). A wrong post-quantum verdict either
// way is a security bug (docs/PLAN.md §7 S13), so every field is checked.
var wantPQC = map[string]want{
	// TLS: the options are the groups; a hybrid's parts are not options.
	"tls hybrid only":          {kex: "hybrid", cat: 3, auth: "classical"},
	"tls hybrid and classical": {kex: "pq-optional", cat: 3, auth: "classical"},
	"tls mlkem alone":          {kex: "pq", cat: 3, notes: []string{"mlkem-alone"}, auth: "pq", authCat: 3},
	// IKE: the weaker of this device's side and the peer's (RFC 7296 §2.15).
	"ike dir psk, peer signature":                        {kex: "classical", auth: "unknown", local: "psk", remote: "unknown", remoteHas: "certificate is not in the configuration"},
	"ike dir psk, peer under classical ca":               {kex: "classical", auth: "classical", local: "psk", remote: "classical", remoteHas: "whose key is classical"},
	"ike dir psk, peer under pq-key ca signed by rsa":    {kex: "classical", auth: "unknown", local: "psk", remote: "unknown", remoteHas: "certificate is not in the configuration"},
	"ike dir psk, peer under rsa-key ca signed by pq":    {kex: "classical", auth: "classical", local: "psk", remote: "classical", remoteHas: "whose key is classical"},
	"ike dir pq, peer signature":                         {kex: "classical", auth: "unknown", local: "pq", remote: "unknown", remoteHas: "certificate is not in the configuration"},
	"ike dir pq, peer under pq ca":                       {kex: "classical", auth: "unknown", local: "pq", remote: "unknown", remoteHas: "certificate is not in the configuration"},
	"ike dir pq, peer psk":                               {kex: "classical", auth: "psk", local: "pq", remote: "psk"},
	"ike dir psk, peer eap":                              {kex: "classical", auth: "unknown", local: "psk", remote: "unknown", remoteHas: "EAP"},
	"ike dir psk, peer key not recorded":                 {kex: "classical", auth: "unknown", local: "psk", remote: "unknown", remoteHas: "pre-shared key is not recorded"},
	"ike dir psk, peer key ref is not a key":             {kex: "classical", auth: "unknown", local: "psk", remote: "unknown", remoteHas: "pre-shared key is not recorded"},
	"ike dir psk, peer not recorded":                     {kex: "classical", auth: "unknown", local: "psk", remote: "unknown", remoteHas: "not recorded (no cbom-netscan:auth:remote)"},
	"ike dir psk, peer method not known to this version": {kex: "classical", auth: "unknown", local: "psk", remote: "unknown", remoteHas: "is not known"},
	// Two phase 1s that agree on the verdict but not on a side: not merged.
	"p2 parents differ only by side": {kex: "unknown", auth: "unknown"},
	// SLH-DSA (version 2): the lowest category in the chain counts.
	"tls slh-dsa chain":                 {kex: "pq", cat: 3, notes: []string{"mlkem-alone"}, auth: "pq", authCat: 1},
	"tls ml-dsa leaf under slh-dsa ca":  {kex: "pq", cat: 3, notes: []string{"mlkem-alone"}, auth: "pq", authCat: 1},
	"tls mlkem-512 alone":               {kex: "pq", cat: 1, notes: []string{"mlkem-alone", "lowest-category"}, auth: "classical"},
	"tls hybrid and mlkem-1024 alone":   {kex: "pq", cat: 3, notes: []string{"mlkem-alone"}, auth: "classical"},
	"tls combiner without kex options":  {kex: "unknown", auth: "classical"},
	"tls kem without kex options":       {kex: "unknown", auth: "classical"},
	"tls classical without kex options": {kex: "classical", auth: "classical"},
	"tls nothing recorded":              {kex: "unknown", auth: "unknown"},
	"tls unknown marker":                {kex: "unknown", auth: "classical"},
	"tls name not referenced":           {kex: "unknown", auth: "classical"},
	"tls ambiguous name":                {kex: "unknown", auth: "classical"},
	"tls combiner cycle":                {kex: "unknown", auth: "classical"},
	"tls cert without key":              {kex: "classical", auth: "unknown"},
	// SSH: the options are the key exchange methods; the host keys authenticate.
	"ssh hybrid offered":             {kex: "pq-optional", cat: 3, auth: "classical"},
	"ssh other kem only":             {kex: "other-pq", notes: []string{"other-kem"}, auth: "classical"},
	"ssh other kem and classical":    {kex: "classical", notes: []string{"other-kem"}, auth: "classical"},
	"ssh mlkem hybrid and other kem": {kex: "other-pq", notes: []string{"other-kem"}, auth: "classical"},
	"ssh unrecognised":               {kex: "unknown", auth: "unknown"},
	"ssh combiner without parts":     {kex: "unknown", auth: "classical"},
	// IKE: an option is the initial group plus one choice per round.
	"ike mandatory round":                     {kex: "hybrid", cat: 3, notes: []string{"addke-responder"}, auth: "classical"},
	"ike optional round":                      {kex: "pq-optional", cat: 3, auth: "classical"},
	"ike kem in ke without kex options":       {kex: "unknown", auth: "classical"},
	"ike frodo round":                         {kex: "other-pq", notes: []string{"other-kem", "addke-responder"}, auth: "classical"},
	"ike optional frodo round":                {kex: "classical", notes: []string{"other-kem"}, auth: "classical"},
	"ike mlkem or frodo round":                {kex: "other-pq", notes: []string{"other-kem", "addke-responder"}, auth: "classical"},
	"ike mlkem or frodo optional":             {kex: "pq-optional", cat: 3, notes: []string{"other-kem"}, auth: "classical"},
	"p2 no pfs under frodo":                   {kex: "other-pq", notes: []string{"other-kem", "addke-responder"}, fromPhase1: "ike frodo round", auth: "classical"},
	"ike ppk required":                        {kex: "ppk", notes: []string{"ppk"}, auth: "psk"},
	"ike ppk optional":                        {kex: "pq-optional", notes: []string{"ppk"}, auth: "psk"},
	"ike ppk unknown":                         {kex: "unknown", auth: "psk"},
	"ike ppk required with an unknown option": {kex: "ppk", notes: []string{"ppk"}, auth: "psk"},
	"ikev1 psk":                               {kex: "classical", notes: []string{"ikev1-psk"}, auth: "psk"},
	"ike no auth":                             {kex: "classical", auth: "unknown"},
	"p1 classical":                            {kex: "classical", auth: "classical"},
	// IPsec phase 2 under IKEv2: its phase 1's verdict, whatever its own PFS,
	// since the first child SA's keys come from SK_d alone (RFC 7296 §2.17).
	"p2 no pfs under hybrid":            {kex: "hybrid", cat: 3, notes: []string{"addke-responder"}, fromPhase1: "ike mandatory round", auth: "classical"},
	"p2 classical pfs under hybrid":     {kex: "hybrid", cat: 3, notes: []string{"addke-responder"}, fromPhase1: "ike mandatory round", auth: "classical"},
	"p2 hybrid pfs under classical":     {kex: "classical", fromPhase1: "p1 classical", auth: "classical"},
	"p2 optional round under classical": {kex: "classical", fromPhase1: "p1 classical", auth: "classical"},
	"p1 classical childless":            {kex: "classical", auth: "classical"},
	"p2 hybrid pfs under childless":     {kex: "classical", notes: []string{"childless-ike"}, fromPhase1: "p1 classical childless", auth: "classical"},
	"p2 classical pfs under classical":  {kex: "classical", fromPhase1: "p1 classical", auth: "classical"},
	"p2 pfs unknown under classical":    {kex: "classical", fromPhase1: "p1 classical", auth: "classical"},
	"p2 pfs unknown under hybrid":       {kex: "hybrid", cat: 3, notes: []string{"addke-responder"}, fromPhase1: "ike mandatory round", auth: "classical"},
	"p2 no pfs under ppk":               {kex: "ppk", notes: []string{"ppk"}, fromPhase1: "ike ppk required", auth: "psk"},
	"p2 orphan":                         {kex: "unknown", auth: "unknown"},
	"p2 two parents":                    {kex: "unknown", auth: "unknown"},
	// A phase 2 that can send its traffic without encryption: that is its
	// verdict, whatever the phase 1 is, which still authenticates.
	"p2 null under hybrid":                        {kex: "unencrypted", fromPhase1: "ike mandatory round", auth: "classical"},
	"p2 aes or null under hybrid":                 {kex: "encryption-optional", fromPhase1: "ike mandatory round", auth: "classical"},
	"p2 aes under hybrid":                         {kex: "hybrid", cat: 3, notes: []string{"addke-responder"}, fromPhase1: "ike mandatory round", auth: "classical"},
	"p2 aes without integrity under hybrid":       {kex: "hybrid", cat: 3, notes: []string{"addke-responder"}, fromPhase1: "ike mandatory round", auth: "classical"},
	"p2 null or unrecognised cipher under hybrid": {kex: "encryption-optional", fromPhase1: "ike mandatory round", auth: "classical"},
	"p2v1 null under v1 psk":                      {kex: "unencrypted", fromPhase1: "ikev1 psk", auth: "psk"},
	"p2v1 null or aes under v1 psk":               {kex: "encryption-optional", fromPhase1: "ikev1 psk", auth: "psk"},
	"p2 null without its phase 1":                 {kex: "unencrypted", auth: "unknown"},
	"p2 null with two phase 1s that differ":       {kex: "encryption-optional", auth: "unknown"},
	// IKEv1: the better of its phase 1 and its own PFS exchange (RFC 2409
	// §5.5), and a pre-shared key is an input to the keys (RFC 8784 §1).
	"p1v1 classical cert":             {kex: "classical", auth: "classical"},
	"p2v1 kem pfs under v1 classical": {kex: "unknown", auth: "classical"},
	"p2v1 no pfs under v1 psk":        {kex: "classical", notes: []string{"ikev1-psk"}, fromPhase1: "ikev1 psk", auth: "psk"},
	"ike unknown version psk":         {kex: "classical", auth: "psk"},
	// PPK, rounds and categories.
	"ike ppk required without kex options": {kex: "ppk", notes: []string{"ppk"}, auth: "psk"},
	"ike ppk bad value":                    {kex: "unknown", auth: "psk"},
	"ike two mandatory rounds":             {kex: "hybrid", cat: 5, notes: []string{"addke-responder"}, auth: "classical"},
	"ikev1 with a round":                   {kex: "unknown", auth: "classical"},
	"tls with an additional round":         {kex: "unknown", auth: "classical"},
	"ssh with ppk":                         {kex: "unknown", auth: "classical"},
	// TLS 1.2 and below cannot be post-quantum.
	"tls12 no options":               {kex: "classical", auth: "classical"},
	"tls12 hybrid option":            {kex: "classical", auth: "classical"},
	"tls kem oid labelled key-agree": {kex: "unknown", auth: "classical"},
	// Authentication: the whole certificate chain, and only listed algorithms.
	"tls mldsa leaf, rsa ca":                         {kex: "classical", auth: "classical"},
	"tls mldsa leaf, ca missing":                     {kex: "classical", auth: "unknown"},
	"ike falcon auth":                                {kex: "classical", auth: "unknown"},
	"ssh pq host key with an unrecognised algorithm": {kex: "classical", auth: "unknown"},
	// Round 3 (second review): IKEv1 has no RFC 8784 PPK, no RFC 9370 rounds,
	// no KEM; versions are normalised; authentication needs every method
	// and the whole chain; several phase 1s must agree on everything.
	"ikev1 ppk required":                      {kex: "unknown", auth: "psk"},
	"ike unknown version ppk required":        {kex: "unknown", auth: "classical"},
	"ikev1 round and ppk":                     {kex: "unknown", auth: "classical"},
	"p2 round under ikev1":                    {kex: "unknown", auth: "classical"},
	"ike version spelled IKEv1 with a round":  {kex: "unknown", auth: "classical"},
	"ike mixed auth psk and rsa":              {kex: "classical", auth: "classical"},
	"ike mldsa auth without certificate":      {kex: "classical", auth: "unknown"},
	"ike pq chain with rsa auth alg":          {kex: "classical", auth: "classical"},
	"ike pq chain":                            {kex: "classical", auth: "unknown", local: "pq", remote: "unknown"}, // the peer is not recorded
	"p1 classical mldsa":                      {kex: "classical", auth: "unknown", local: "pq", remote: "unknown"},
	"p2 parents agree on kex, differ on auth": {kex: "unknown", auth: "unknown"},
	"tls rsa leaf, ca without key":            {kex: "classical", auth: "classical"},
	"tls chain cycle":                         {kex: "classical", auth: "unknown"},
	"tls two CAs with one subject":            {kex: "classical", auth: "unknown"},
	"tls version spelled TLSv1.2":             {kex: "classical", auth: "classical"},
	"tls option names a part only":            {kex: "unknown", auth: "classical"},
	"tls name-only mlkem as key-agree":        {kex: "unknown", auth: "classical"},
	"tls 257 options":                         {kex: "unknown", auth: "classical"},
	"ike 4160 combinations":                   {kex: "unknown", auth: "classical"},
	// Round 4: a TLS version that is not 1.3 and not 1.2 or below gives nothing
	// better than classical; DTLS 1.3 is TLS 1.3; IKEv2 with ppk=unknown.
	"tls unknown version with hybrid options":    {kex: "unknown", auth: "classical"},
	"tls unreadable version with hybrid options": {kex: "unknown", auth: "classical"},
	"tls unknown version classical":              {kex: "classical", auth: "classical"},
	"dtls 1.3 hybrid":                            {kex: "hybrid", cat: 3, auth: "classical"},
	"ikev2 ppk unknown":                          {kex: "unknown", auth: "classical"},
	// Round 5: certificates the configuration names but the backup does
	// not hold. A missing one is named; it can make a verdict unknown, never
	// better; a found one with a space in its name is still matched.
	"tls cert not in backup": {kex: "pq-optional", cat: 3, auth: "unknown", authNotes: []string{"cert-not-in-backup"},
		authHas: `the certificate "Fortinet_Factory" it names (line 12) is not in the backup`},
	"tls default cert not in backup": {kex: "pq-optional", cat: 3, auth: "unknown", authNotes: []string{"cert-not-in-backup"},
		authHas: `the certificate "Fortinet_GUI_Server", a firmware default, is not in the backup`},
	"tls cert partly in backup": {kex: "pq-optional", cat: 3, auth: "unknown", authNotes: []string{"cert-not-in-backup"},
		authHas: `"missing-leaf" it names (line 30) is not in the backup, so the post-quantum keys of the others do not settle it`},
	"tls cert name with a space": {kex: "pq-optional", cat: 3, auth: "classical"},
	"ike cert partly in backup": {kex: "classical", auth: "classical", local: "classical", remote: "unknown", authNotes: []string{"cert-not-in-backup"},
		authHas: `the certificate "Fortinet_Factory" it names (line 460, vdom branch) is not in the backup`},
}

func pqcRuleSet(t *testing.T) *rules.RuleSet {
	t.Helper()
	rs, err := rules.Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestPQCVerdicts(t *testing.T) {
	rs := pqcRuleSet(t)
	r := Run(readFile(t, "testdata/pqc/verdicts.cdx.json"), []*rules.RuleSet{rs}, Meta{})
	if len(r.Protocols) != len(wantPQC) {
		t.Errorf("%d protocols assessed, want %d", len(r.Protocols), len(wantPQC))
	}
	for _, p := range r.Protocols {
		w, ok := wantPQC[p.Name]
		if !ok {
			t.Errorf("no expectation for %q", p.Name)
			continue
		}
		k, a := p.KeyExchange, p.Authentication
		notes := w.notes
		if notes == nil {
			notes = []string{}
		}
		if k.Verdict != w.kex || k.NISTCategory != w.cat || !slices.Equal(k.Notes, notes) || p.FromPhase1 != w.fromPhase1 {
			t.Errorf("%s: key exchange %s, category %d, notes %q, from phase 1 %q; want %s, %d, %q, %q (reason %q)",
				p.Name, k.Verdict, k.NISTCategory, k.Notes, p.FromPhase1, w.kex, w.cat, notes, w.fromPhase1, k.Reason)
		}
		if a.Verdict != w.auth || a.NISTCategory != w.authCat {
			t.Errorf("%s: authentication %s, category %d; want %s, %d (reason %q)", p.Name, a.Verdict, a.NISTCategory, w.auth, w.authCat, a.Reason)
		}
		if !slices.Equal(a.Notes, w.authNotes) || !strings.Contains(a.Reason, w.authHas) {
			t.Errorf("%s: authentication notes %q, reason %q; want %q and a reason with %q", p.Name, a.Notes, a.Reason, w.authNotes, w.authHas)
		}
		if w.local != "" && (a.Local == nil || a.Remote == nil || a.Local.Verdict != w.local || a.Remote.Verdict != w.remote) {
			t.Errorf("%s: sides %+v / %+v; want this device %s, peer %s", p.Name, a.Local, a.Remote, w.local, w.remote)
		}
		if p.Type == "ike" {
			switch {
			case a.Local == nil || a.Remote == nil:
				t.Errorf("%s: an IKE verdict without both sides", p.Name)
			case a.Local.Label != rules.Label(rs.PQC.Authentication, a.Local.Verdict) || a.Remote.Label != rules.Label(rs.PQC.Authentication, a.Remote.Verdict):
				t.Errorf("%s: side labels %q / %q do not match their verdicts %s / %s", p.Name, a.Local.Label, a.Remote.Label, a.Local.Verdict, a.Remote.Verdict)
			case a.Remote.Verdict == "unknown" && a.Remote.Reason == "":
				t.Errorf("%s: an unknown peer side without a reason", p.Name)
			case !slices.Contains([]string{"", "psk", "signature", "eap", "unknown"}, a.Remote.Method):
				t.Errorf("%s: peer method %q", p.Name, a.Remote.Method)
			case w.remoteHas != "" && !strings.Contains(a.Remote.Reason, w.remoteHas):
				t.Errorf("%s: peer reason %q, want it to mention %q", p.Name, a.Remote.Reason, w.remoteHas)
			}
		}
		if k.Verdict == "unknown" && k.Reason == "" {
			t.Errorf("%s: unknown key exchange without a reason", p.Name)
		}
		if a.Verdict == "unknown" && a.Reason == "" {
			t.Errorf("%s: unknown authentication without a reason", p.Name)
		}
		if k.Label == "" || k.Label == k.Verdict || a.Label == "" || a.Label == a.Verdict {
			t.Errorf("%s: labels %q, %q not taken from the rule set", p.Name, k.Label, a.Label)
		}
	}
}

// Every verdict and note the logic can give has a fixture case that gives it
// (docs/PLAN.md: every verdict gets a fixture with its expected result before
// it ships), and the expectations use no ID the rule set does not define.
func TestPQCCoverage(t *testing.T) {
	// The fixture records FortiOS settings and no firmware version. The note
	// that depends on one has its cases in TestPPKWithEAP, and those for PAN-OS
	// in TestPANOSFallback and TestPANOSCertificates.
	kex, auth, notes := map[string]bool{}, map[string]bool{}, map[string]bool{rules.NotePPKEAP: true, rules.NoteAddKEFallback: true, rules.NoteCertNotInConfig: true}
	for name, w := range wantPQC {
		kex[w.kex], auth[w.auth] = true, true
		for _, n := range append(slices.Clone(w.notes), w.authNotes...) {
			notes[n] = true
		}
		if !slices.Contains(rules.KeyExchangeVerdicts, w.kex) || !slices.Contains(rules.AuthenticationVerdicts, w.auth) {
			t.Errorf("%s expects an undefined verdict", name)
		}
	}
	for _, list := range []struct {
		what string
		ids  []string
		got  map[string]bool
	}{{"key exchange verdict", rules.KeyExchangeVerdicts, kex}, {"authentication verdict", rules.AuthenticationVerdicts, auth}, {"note", rules.PQCNotes, notes}} {
		for _, id := range list.ids {
			if !list.got[id] {
				t.Errorf("%s %q has no fixture case", list.what, id)
			}
		}
		if len(list.got) != len(list.ids) {
			t.Errorf("fixture expectations use %d %ss, the rule set defines %d", len(list.got), list.what, len(list.ids))
		}
	}
}

// Which algorithm a repeated bom-ref means is not known, so neither is whether a
// tunnel that uses one encrypts its traffic.
func TestPQCRepeatedCipher(t *testing.T) {
	for _, tc := range []struct {
		name string
		algs []string // the algorithms that have the bom-ref of the tunnel's cipher
		want string
	}{
		{"a cipher", []string{"AES-256-GCM"}, "classical"},
		{"no encryption", []string{"NULL"}, "unencrypted"},
		{"one or the other", []string{"AES-256-GCM", "NULL"}, "unknown"},
	} {
		for _, slots := range []bool{true, false} {
			b := &propBuilder{}
			b.alg("ECP-384", "key-agree", "")
			b.alg("RSA-2048", "pke", "1.2.840.113549.1.1.1")
			for _, name := range tc.algs {
				b.alg(name, propCiphers[name].primitive, "")
				b.comps[len(b.comps)-1]["bom-ref"] = "a:cipher"
			}
			b.proto(propProto{name: "ike", typ: "ike", ver: "2", options: []string{"ECP-384"}})
			b.proto(propProto{name: "tunnel", typ: "ipsec", options: []string{model.KexNone}, parent: "ike", ciphers: []string{"cipher"}, slots: slots})
			k := protocolNamed(t, Run(b.cbom(t), []*rules.RuleSet{pqcRuleSet(t)}, Meta{}), "tunnel").KeyExchange
			if k.Verdict != tc.want {
				t.Errorf("%s (IKEv2 slots: %t): %s (%s), want %s", tc.name, slots, k.Verdict, k.Reason, tc.want)
			}
		}
	}
}

// The options of an IKEv2 tunnel are its groups times each round's choices,
// and the report keeps the recorded form for display.
func TestPQCOptions(t *testing.T) {
	r := Run(readFile(t, "testdata/pqc/verdicts.cdx.json"), []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
	byName := map[string]ProtocolResult{}
	for _, p := range r.Protocols {
		byName[p.Name] = p
	}
	k := byName["ike optional round"].KeyExchange
	var got []string
	for _, o := range k.Options {
		got = append(got, strings.Join(o.Algorithms, "+")+"="+o.Class)
	}
	if want := []string{"ECP-384=classical", "ECP-384+ML-KEM-768=hybrid"}; !slices.Equal(got, want) {
		t.Errorf("options = %q, want %q", got, want)
	}
	// A hybrid whose post-quantum part is not a NIST standard is an other-kem
	// option, not a classical one.
	var mixed []string
	for _, o := range byName["ssh mlkem hybrid and other kem"].KeyExchange.Options {
		mixed = append(mixed, strings.Join(o.Algorithms, "+")+"="+o.Class)
	}
	if want := []string{"mlkem768x25519-sha256=hybrid", "sntrup761x25519-sha512=other-kem"}; !slices.Equal(mixed, want) {
		t.Errorf("options = %q, want %q", mixed, want)
	}
	if !slices.Equal(k.Offered, []string{"ECP-384"}) || len(k.Rounds) != 1 || !slices.Equal(k.Rounds[0], []string{"none", "ML-KEM-768"}) {
		t.Errorf("recorded form = %q %q", k.Offered, k.Rounds)
	}
	if l := byName["tls hybrid only"].Lines; l == nil || l.Last != l.First+3 {
		t.Errorf("lines = %+v, want the protocol's first and last occurrence", l)
	}
	if a := byName["tls mlkem alone"].Authentication; !slices.Equal(a.Certificates, []string{"cert-mldsa"}) || !slices.Equal(a.Algorithms, []string{"ML-DSA-65", "ML-DSA-87"}) {
		t.Errorf("authentication = %+v", a)
	}
}

// The FortiOS golden CBOMs give the verdicts the hand-written sample report
// shows for Example A (docs/samples/assessment-sample.md), except that the
// mandatory ML-KEM round of dc-sig now counts as required, admin HTTPS TLS
// 1.2 is classical (TLS 1.2 has no KEM key exchange), and admin HTTPS TLS
// 1.3 is post-quantum optional: the backup is FortiOS 7.6.7, FIPS-CC is off
// by default, and from 7.6.5 the firmware offers X25519MLKEM768 to clients
// that support it (firmware fact admin-https-tls-pq-optional).
func TestPQCExampleA(t *testing.T) {
	r := Run(readFile(t, "../testdata/golden/fortios-certs-sslvpn-7.6.cdx.json"), []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
	want := map[string]string{
		"FortiOS IPsec phase1-interface dc-sig":      "hybrid",
		"FortiOS SSL VPN TLS 1.3":                    "pq-optional",
		"FortiOS IPsec phase1-interface partner-sig": "classical",
		"FortiOS SSL VPN TLS 1.2":                    "classical",
		"FortiOS admin SSH":                          "classical",
		"FortiOS admin HTTPS TLS 1.2":                "classical",
		"FortiOS admin HTTPS TLS 1.3":                "pq-optional",
	}
	for _, p := range r.Protocols {
		if w, ok := want[p.Name]; !ok || p.KeyExchange.Verdict != w {
			t.Errorf("%s: %s, want %s", p.Name, p.KeyExchange.Verdict, w)
		}
	}
	if len(r.Protocols) != len(want) {
		t.Errorf("%d protocols, want %d", len(r.Protocols), len(want))
	}
	for _, p := range r.Protocols {
		if p.Name == "FortiOS admin HTTPS TLS 1.3" {
			k := p.KeyExchange
			if k.NISTCategory != 3 || !slices.Equal(k.Facts, []string{"admin-https-tls-pq-optional"}) || k.OfferedSource != "firmware-fact" || !slices.Equal(k.Offered, []string{"X25519MLKEM768"}) {
				t.Errorf("admin HTTPS TLS 1.3: %+v, want category 3 from fact admin-https-tls-pq-optional", k)
			}
		}
	}
	if r.FactTable == nil || r.FactTable.ID != "fortios-facts" || r.FactTable.Version < 1 {
		t.Errorf("FactTable = %+v, want the fortios-facts table named", r.FactTable)
	}
}

// A CBOM written by cbom-netscan records kex:options wherever it knows them,
// so their absence means the options are unknown; only TLS 1.2 and below,
// which cannot be post-quantum, are judged without them.
func TestPQCOwnTool(t *testing.T) {
	r := Run(readFile(t, "testdata/pqc/own-tool.cdx.json"), []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
	want := map[string]string{
		"own tls13 classical refs without kex options": "unknown",
		"own tls12 without options":                    "classical",
		"own tls unknown version with classical refs":  "unknown",
		"own tls13 with a duplicated ref":              "unknown",
	}
	for _, p := range r.Protocols {
		if w, ok := want[p.Name]; !ok || p.KeyExchange.Verdict != w {
			t.Errorf("%s: %s, want %s (reason %q)", p.Name, p.KeyExchange.Verdict, w, p.KeyExchange.Reason)
		}
	}
	if len(r.Protocols) != len(want) {
		t.Errorf("%d protocols, want %d", len(r.Protocols), len(want))
	}
}

// Another tool's CBOM (no cbom-netscan property): a protocol whose key
// exchange references are all classical is judged from them; a KEM, or an
// algorithm whose role cannot be told, makes it unknown.
func TestPQCOtherTool(t *testing.T) {
	r := Run(readFile(t, "testdata/pqc/other-tool.cdx.json"), []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
	want := map[string]string{
		"other tls13 classical refs":             "classical",
		"other tls13 with an unclassifiable ref": "unknown",
		"other tls13 with a kem":                 "unknown",
		"other ike classical":                    "classical",
	}
	for _, p := range r.Protocols {
		if w, ok := want[p.Name]; !ok || p.KeyExchange.Verdict != w {
			t.Errorf("%s: %s, want %s (reason %q)", p.Name, p.KeyExchange.Verdict, w, p.KeyExchange.Reason)
		}
	}
	if len(r.Protocols) != len(want) {
		t.Errorf("%d protocols, want %d", len(r.Protocols), len(want))
	}
}

// The size limits give unknown for the right reason, a post-quantum
// signature recorded as something other than a signature is not trusted,
// and version spellings are normalised.
func TestPQCLimitsAndContradictions(t *testing.T) {
	r := Run(readFile(t, "testdata/pqc/verdicts.cdx.json"), []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
	reasons := map[string]string{
		"tls 257 options":                         "more than 256",
		"ike 4160 combinations":                   "more than 4096 combinations",
		"ikev2 ppk unknown":                       "does not say whether",
		"tls unknown version with hybrid options": "TLS version is not recorded",
	}
	for _, p := range r.Protocols {
		if want, ok := reasons[p.Name]; ok && !strings.Contains(p.KeyExchange.Reason, want) {
			t.Errorf("%s: reason %q, want it to mention %q", p.Name, p.KeyExchange.Reason, want)
		}
	}
	run := &pqcRun{d: pqcRuleSet(t).PQC}
	if class, _ := run.algClass(&Component{Name: "x", OID: "2.16.840.1.101.3.4.3.18", Primitive: "pke"}); class != "unknown" {
		t.Errorf("ML-DSA OID recorded as pke: %s, want unknown", class)
	}
	if class, cat := run.algClass(&Component{Name: "ML-DSA-65", OID: "2.16.840.1.101.3.4.3.18", Primitive: "signature"}); class != "pq" || cat != 3 {
		t.Errorf("ML-DSA-65: %s %d, want pq 3", class, cat)
	}
	// SLH-DSA counts from version 2 on, pure and pre-hash, by OID; recorded
	// with another primitive it is unknown, as ML-DSA is.
	for _, c := range []struct {
		name, oid string
		cat       int
	}{
		{"SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20", 1},
		{"SLH-DSA-SHAKE-192f", "2.16.840.1.101.3.4.3.29", 3},
		{"HashSLH-DSA-SHAKE-256f-with-SHAKE256", "2.16.840.1.101.3.4.3.46", 5},
	} {
		if class, cat := run.algClass(&Component{Name: c.name, OID: c.oid, Primitive: "signature"}); class != "pq" || cat != c.cat {
			t.Errorf("%s: %s %d, want pq %d", c.name, class, cat, c.cat)
		}
	}
	if class, _ := run.algClass(&Component{Name: "x", OID: "2.16.840.1.101.3.4.3.20", Primitive: "pke"}); class != "unknown" {
		t.Errorf("SLH-DSA OID recorded as pke: %s, want unknown", class)
	}
	for _, v := range []string{"1", "1.0", "IKEv1", "v1"} {
		if ikeVersion(v) != "1" {
			t.Errorf("ikeVersion(%q) = %q, want 1", v, ikeVersion(v))
		}
	}
	for _, v := range []string{"1.2", "TLSv1.2", "DTLS 1.0", "SSLv3", "tls1.1"} {
		if !legacyTLS(v) {
			t.Errorf("legacyTLS(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"1.3", "TLSv1.3", ""} {
		if legacyTLS(v) {
			t.Errorf("legacyTLS(%q) = true, want false", v)
		}
	}
}
