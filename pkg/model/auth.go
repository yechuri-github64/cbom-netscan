// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package model

// Authentication properties record, on an IKE protocol component, how the
// peer authenticates to this device. RFC 7296 §2.15 lets each direction use
// its own method and keys, and impersonating either side is enough, so an
// assessment needs both; the CycloneDX 1.6 auth references describe this
// device's own credential only. They are vendor-neutral.
const (
	// PropAuthRemote is the peer's method: AuthPSK, AuthSignature, AuthEAP,
	// or AuthUnknown when the configuration does not say.
	PropAuthRemote = "cbom-netscan:auth:remote"
	// PropAuthRemoteRefs lists, space-separated, the bom-refs of what the
	// CBOM holds about the peer's credential: the pre-shared key it uses, or
	// the CA certificates, any one of which its certificate must chain to.
	// The peer's own certificate is never in a configuration.
	PropAuthRemoteRefs = "cbom-netscan:auth:remote-refs"

	AuthPSK       = "psk"
	AuthSignature = "signature"
	AuthEAP       = "eap"
	AuthUnknown   = "unknown"
)
