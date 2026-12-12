package omemo

import (
	"context"
	"errors"
	"fmt"
)

// ErrUntrustedDevice is returned for a recipient device whose identity key
// has no trust decision (TrustUndecided) and no TrustResolver is configured,
// or whose resolver declined it.
var ErrUntrustedDevice = errors.New("omemo: device is untrusted")

// ErrBlockedDevice is returned for a recipient device explicitly marked
// TrustUntrusted; such a device is always skipped regardless of a resolver.
var ErrBlockedDevice = errors.New("omemo: device is blocked")

// ErrNoTransportKey is returned by EncryptTransportKey for ProtocolV2,
// whose key transports carry no key of the application's.
var ErrNoTransportKey = errors.New("omemo: protocol has no transport key")

// ErrNoRecipients is returned by EncryptMessage when every recipient device
// failed, so no message could be produced at all.
var ErrNoRecipients = errors.New("omemo: no recipient device could be encrypted for")

// ErrUnknownSession is returned by DecryptMessage when an incoming message
// carries no KeyExchange but no session for its sender device exists.
var ErrUnknownSession = errors.New("omemo: no session for sender device")

// ErrOwnDeviceKeyMissing is returned by DecryptMessage when an incoming
// message carries no RecipientKey for the local device.
var ErrOwnDeviceKeyMissing = errors.New("omemo: message has no key for this device")

// ErrPreKeyNotFound is returned by DecryptMessage (via Store.ConsumePreKey)
// when an incoming PreKeyMessage names a one-time prekey ID we don't have -
// almost always because the sender built the session from a stale cached
// bundle referencing an ID we already consumed and deleted (one-time
// prekeys are exactly that: usable once). The session that message would
// have started can never be recovered, same as ErrUnknownSession - callers
// should treat the two the same way (heal by pushing a fresh session).
var ErrPreKeyNotFound = errors.New("omemo: one-time prekey not found (already consumed or unknown)")

// TrustResolver is consulted for a recipient device in TrustUndecided state.
// Returning nil trusts the device for this call and persists that decision;
// returning an error skips the device for this call without persisting
// anything, leaving it TrustUndecided for future calls.
type TrustResolver func(ctx context.Context, dev Device, identityKey []byte) error

// DeviceError reports a per-recipient-device failure during a best-effort
// multi-device operation such as EncryptMessage.
type DeviceError struct {
	Device Device
	Err    error
}

func (e *DeviceError) Error() string {
	return fmt.Sprintf("device %s/%d: %v", e.Device.JID, e.Device.ID, e.Err)
}

func (e *DeviceError) Unwrap() error { return e.Err }

// ErrInvalidDeviceID is returned when a device ID outside OMEMO's permitted
// 1..MaxDeviceID range is offered as this device's own ID (InitIdentity,
// RotateDeviceID). See MaxDeviceID for why the upper bound matters.
var ErrInvalidDeviceID = errors.New("omemo: device id out of range (must be 1..2^31-1)")
