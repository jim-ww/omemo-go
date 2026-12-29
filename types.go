// Package omemo implements OMEMO 2 (XEP-0384) and legacy OMEMO 1
// (eu.siacs.conversations.axolotl) as a transport- and storage-independent
// orchestration layer on top of a Signal-protocol backend. It builds and
// parses OMEMO protocol objects, manages device, session, bundle and trust
// state, and decides when cryptographic operations happen - it never
// implements cryptography itself.
package omemo

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

// Protocol distinguishes the two OMEMO wire protocols this library can
// speak. They share the Double Ratchet and X3DH DH-chain machinery but
// differ in identity key type, payload cipher, and wire format - see
// internal/signal for how each is dispatched.
type Protocol int

const (
	// ProtocolV2 is XEP-0384 (OMEMO 2, urn:xmpp:omemo:2). Identity keys are
	// Ed25519.
	ProtocolV2 Protocol = iota

	// ProtocolV1 is legacy, pre-standardization OMEMO
	// (eu.siacs.conversations.axolotl). Identity keys are native Curve25519,
	// signed via XEdDSA.
	ProtocolV1
)

func (p Protocol) String() string {
	switch p {
	case ProtocolV1:
		return "v1"
	case ProtocolV2:
		return "v2"
	default:
		return "unknown"
	}
}

// DeviceID identifies a single OMEMO device belonging to some JID.
type DeviceID uint32

// Device identifies one specific OMEMO-capable client instance.
type Device struct {
	JID string
	ID  DeviceID
}

// SignedPreKey is the public half of a bundle's signed prekey, rotated
// periodically (OMEMO recommends every one to four weeks).
type SignedPreKey struct {
	ID        uint32
	Public    []byte
	Signature []byte
}

// PreKey is the public half of a single one-time prekey offered in a bundle.
// OMEMO demands a bundle carry at least 25, recommended around 100.
type PreKey struct {
	ID     uint32
	Public []byte
}

// Bundle is a device's published X3DH key material, as fetched from or
// published to whatever transport (e.g. XMPP PEP) the application provides.
type Bundle struct {
	Device Device

	// IdentityKey is the device's public identity key: 32-byte Ed25519 for
	// ProtocolV2, 32-byte Curve25519 for ProtocolV1.
	IdentityKey  []byte
	SignedPreKey SignedPreKey

	// PreKeys is the pool a bundle publisher offers; a consumer establishing
	// a session picks exactly one and the publisher MUST NOT reuse it.
	PreKeys []PreKey
}

// DeviceList is the set of active device IDs known for a JID.
type DeviceList struct {
	JID     string
	Devices []DeviceID
}

// TrustState describes the trust decision associated with a remote device's
// identity key.
type TrustState int

const (
	// TrustUndecided means no trust decision has been made yet. Encrypting to
	// such a device is refused unless a TrustResolver is configured.
	TrustUndecided TrustState = iota

	// TrustTrusted means the identity key has been verified or accepted.
	TrustTrusted

	// TrustUntrusted means the identity key has been explicitly rejected
	// (e.g. it changed unexpectedly). Such a device is always skipped.
	TrustUntrusted
)

func (s TrustState) String() string {
	switch s {
	case TrustTrusted:
		return "trusted"
	case TrustUntrusted:
		return "untrusted"
	default:
		return "undecided"
	}
}

// MaxDeviceID is the largest device ID OMEMO permits. XEP-0384 specifies a
// device ID as "a randomly generated integer between 1 and 2^31 - 1", and
// that upper bound is not cosmetic: every libsignal-derived implementation
// (Conversations, Dino, Gajim's plugin, ...) parses the sid/rid attributes
// into a *signed* 32-bit integer. A device ID above this bound is unsigned-
// only, so those clients throw while parsing the stanza header and drop the
// ENTIRE message - including the keys in it addressed to their own devices,
// not just ours. One out-of-range device in a recipient list is therefore
// enough to make every message silently undeliverable to every
// libsignal-based client in that chat.
const MaxDeviceID DeviceID = 1<<31 - 1

// Valid reports whether d is in OMEMO's permitted device ID range
// (1..MaxDeviceID). Zero is excluded as well as out-of-range: XEP-0384's
// range starts at 1, and libsignal treats 0 as "no device".
func (d DeviceID) Valid() bool { return d >= 1 && d <= MaxDeviceID }

// GenerateDeviceID draws a uniformly random device ID in OMEMO's permitted
// range (1..MaxDeviceID). Use it rather than taking four random bytes as a
// uint32: half of those values exceed MaxDeviceID and produce a device no
// libsignal-based client can talk to (see MaxDeviceID).
func GenerateDeviceID() (DeviceID, error) {
	// MaxDeviceID values are possible (1..MaxDeviceID), drawn as 0..Max-1
	// then shifted - rand.Int's bound is exclusive, and a modulo of a raw
	// 32-bit draw would be biased.
	n, err := rand.Int(rand.Reader, big.NewInt(int64(MaxDeviceID)))
	if err != nil {
		return 0, fmt.Errorf("generate device id: %w", err)
	}
	return DeviceID(n.Uint64()) + 1, nil
}
