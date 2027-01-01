// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"slices"
	"strconv"
	"strings"
)

// Key exchange properties record, on a protocol component, which key
// exchange options a peer can choose from. The CycloneDX 1.6 references
// cannot say this on their own (MAPPING.md §4.5): a protocol references a
// hybrid group and also its parts, and IKEv2 ke mixes DH alternatives with
// RFC 9370 additional rounds. They are vendor-neutral, so a reader of the
// CBOM (such as an assessment) needs no knowledge of a vendor's tokens.
const (
	// PropKexOptions lists the options by component name, space-separated,
	// in configured order: TLS groups, SSH key exchange methods, IKE DH
	// groups, or IPsec phase 2 PFS groups. KexNone means a phase 2 without
	// PFS, whose keys come from its phase 1 alone.
	PropKexOptions = "cbom-netscan:kex:options"

	// PropKexPPK is "required" or "optional" when an IKEv2 tunnel mixes in
	// an RFC 8784 post-quantum preshared key, or KexUnknown when the IKE
	// version is unknown.
	PropKexPPK = "cbom-netscan:kex:ppk"

	// PropKexUnknownReason says why the options are not recorded, or why
	// KexUnknown is among them.
	PropKexUnknownReason = "cbom-netscan:kex:unknown-reason"

	// KexNone in an additional round makes the round optional (RFC 9370
	// §2.2.1); as PropKexOptions it means no key exchange of its own.
	KexNone = "none"

	// KexUnknown stands for a configured option the tool does not
	// recognise, a round whose IKE version is unknown, or an option that a
	// peer may have besides the listed ones, so a reader cannot mistake an
	// incomplete list for a complete one.
	KexUnknown = "unknown"
)

// PropKexAdditional is the property for RFC 9370 additional key exchange
// round n (1 to 7): its options by component name, with KexNone listed when
// the round is optional.
func PropKexAdditional(n int) string {
	return "cbom-netscan:kex:additional-" + strconv.Itoa(n)
}

// KexList collects option names for a key exchange property, in order and
// without duplicates.
type KexList []string

// Add appends name unless it is already listed.
func (l *KexList) Add(name string) {
	if !slices.Contains(*l, name) {
		*l = append(*l, name)
	}
}

// String is the property value: the names, space-separated.
func (l KexList) String() string {
	return strings.Join(l, " ")
}
