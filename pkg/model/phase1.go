// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package model

// An IPsec phase 2 depends on the phase 1 its keys come from. Some firewalls
// let a tunnel use one of several: IKEv2 with a fallback to IKEv1, or more
// than one gateway. The dependencies alone do not say that, nor that one of
// them is missing, so it is recorded on the phase 2.
const (
	// PropIPsecPhase1 is one of the values below. Without it, every phase 1
	// is in the CBOM, and they agree.
	PropIPsecPhase1 = "cbom-netscan:ipsec:phase1"

	// AnyPhase1: any one of the phase 1s can create the tunnel's keys, so an
	// attacker needs only the weakest.
	AnyPhase1 = "any"

	// UnknownPhase1: a phase 1 that can create them is not in the CBOM, so
	// nothing holds for the tunnel, whatever the others are.
	UnknownPhase1 = "unknown"
)
