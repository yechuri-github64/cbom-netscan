// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package model

// An IPsec phase 2 depends on the phase 1 its keys come from. Some firewalls
// let a tunnel use one of several: IKEv2 with a fallback to IKEv1, or more
// than one gateway. The dependencies alone do not say that, so it is recorded
// on the phase 2.
const (
	// PropIPsecPhase1 is AnyPhase1 when any one of the phase 1s can create
	// the tunnel's keys. An attacker then needs only the weakest.
	PropIPsecPhase1 = "cbom-netscan:ipsec:phase1"

	// AnyPhase1 is the value of PropIPsecPhase1.
	AnyPhase1 = "any"
)
