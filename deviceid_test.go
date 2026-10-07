package omemo_test

import (
	"context"
	"errors"
	"testing"

	omemo "github.com/jim-ww/omemo-go"
	"github.com/jim-ww/omemo-go/memstore"
)

func TestDeviceIDValid(t *testing.T) {
	for _, tc := range []struct {
		id   omemo.DeviceID
		want bool
	}{
		{0, false},
		{1, true},
		{343125113, true},
		{omemo.MaxDeviceID, true},
		{omemo.MaxDeviceID + 1, false},
		// Observed in the wild from a client that drew four random bytes as
		// a uint32: unsigned-only, so libsignal peers drop whole stanzas
		// naming it.
		{3876150189, false},
		{^omemo.DeviceID(0), false},
	} {
		if got := tc.id.Valid(); got != tc.want {
			t.Errorf("DeviceID(%d).Valid() = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestGenerateDeviceIDInRange(t *testing.T) {
	// Half of all uint32 values are out of range, so a generator that drew
	// from the full width would fail this within the first handful of
	// iterations rather than needing a statistical argument.
	for i := range 2000 {
		id, err := omemo.GenerateDeviceID()
		if err != nil {
			t.Fatalf("GenerateDeviceID: %v", err)
		}
		if !id.Valid() {
			t.Fatalf("iteration %d: GenerateDeviceID returned out-of-range id %d", i, id)
		}
	}
}

func TestInitIdentityRejectsOutOfRangeDeviceID(t *testing.T) {
	ctx := context.Background()
	for _, protocol := range protocols {
		t.Run(protocol.String(), func(t *testing.T) {
			store := memstore.New()
			err := omemo.InitIdentity(ctx, store, "alice@example.test", omemo.MaxDeviceID+1, protocol)
			if !errors.Is(err, omemo.ErrInvalidDeviceID) {
				t.Fatalf("InitIdentity with out-of-range device id: err = %v, want ErrInvalidDeviceID", err)
			}
			// The rejected ID must not have been persisted on the way out:
			// a half-initialized store would let the next NewManager come
			// up on exactly the identity that was just refused.
			dev, err := store.LocalDevice(ctx)
			if err == nil && dev.ID != 0 {
				t.Fatalf("InitIdentity stored local device %d despite rejecting the device id", dev.ID)
			}
		})
	}
}

// TestRotateDeviceIDKeepsIdentityRebuildsSessions pins the two properties
// the whole repair depends on: re-numbering a device must not re-key it (or
// every peer's verified fingerprint is lost over what is only a bad
// integer), and it must still leave peers able to reach the renumbered
// device.
func TestRotateDeviceIDKeepsIdentityRebuildsSessions(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol.String(), func(t *testing.T) {
			ctx := context.Background()
			net := newFakeNetwork()

			// 3876150189 is out of range - exactly the identity this repair
			// exists for - but InitIdentity now refuses it, so the test
			// rotates a valid-but-arbitrary id instead. What is being
			// asserted is the preservation, which doesn't depend on the old
			// id's value.
			alice := setup(t, ctx, net, "alice@example.test", 111, protocol)
			bob := setup(t, ctx, net, "bob@example.test", 222, protocol)

			fprBefore, err := alice.Bundle(ctx)
			if err != nil {
				t.Fatalf("Bundle before rotation: %v", err)
			}

			// Establish a session in both directions first, so the rotation
			// has something it could plausibly destroy.
			enc, _, err := alice.EncryptMessage(ctx, "bob@example.test", []byte("before"))
			if err != nil {
				t.Fatalf("EncryptMessage before rotation: %v", err)
			}
			if _, err := bob.DecryptMessage(ctx, enc); err != nil {
				t.Fatalf("DecryptMessage before rotation: %v", err)
			}
			// That handshake consumed one of bob's one-time prekeys. A real
			// client republishes its bundle so the consumed ID stops being
			// offered; without it, alice's post-rotation handshake below
			// picks the same dead prekey and fails for a reason that has
			// nothing to do with rotation.
			if err := bob.PublishBundle(ctx); err != nil {
				t.Fatalf("bob.PublishBundle after consuming a prekey: %v", err)
			}

			if err := alice.RotateDeviceID(ctx, 333); err != nil {
				t.Fatalf("RotateDeviceID: %v", err)
			}
			if got := alice.LocalDevice().ID; got != 333 {
				t.Fatalf("LocalDevice().ID after rotation = %d, want 333", got)
			}

			fprAfter, err := alice.Bundle(ctx)
			if err != nil {
				t.Fatalf("Bundle after rotation: %v", err)
			}
			if string(fprAfter.IdentityKey) != string(fprBefore.IdentityKey) {
				t.Error("RotateDeviceID changed the identity key; peers would have to re-verify the fingerprint")
			}
			if fprAfter.Device.ID != 333 {
				t.Errorf("Bundle after rotation carries device id %d, want 333", fprAfter.Device.ID)
			}

			// Alice's sessions are deliberately gone (see RotateDeviceID),
			// so this message carries a fresh key exchange - which is
			// precisely what lets bob bind a session to the new device ID
			// without being told anything about the rotation.
			enc, _, err = alice.EncryptMessage(ctx, "bob@example.test", []byte("after"))
			if err != nil {
				t.Fatalf("EncryptMessage after rotation: %v", err)
			}
			if enc.Sender.ID != 333 {
				t.Errorf("message after rotation has sender id %d, want 333", enc.Sender.ID)
			}
			var sawKeyExchange bool
			for _, k := range enc.Keys {
				if k.Device == 222 && k.KeyExchange != nil {
					sawKeyExchange = true
				}
			}
			if !sawKeyExchange {
				t.Error("message after rotation carries no key exchange for bob; bob can never bind a session to the new device id")
			}
			pt, err := bob.DecryptMessage(ctx, enc)
			if err != nil {
				t.Fatalf("DecryptMessage after rotation: %v", err)
			}
			if string(pt) != "after" {
				t.Errorf("decrypted %q, want %q", pt, "after")
			}
		})
	}
}

func TestRotateDeviceIDRejectsOutOfRange(t *testing.T) {
	ctx := context.Background()
	net := newFakeNetwork()
	alice := setup(t, ctx, net, "alice@example.test", 111, omemo.ProtocolV1)

	if err := alice.RotateDeviceID(ctx, omemo.MaxDeviceID+1); !errors.Is(err, omemo.ErrInvalidDeviceID) {
		t.Fatalf("RotateDeviceID out of range: err = %v, want ErrInvalidDeviceID", err)
	}
	if got := alice.LocalDevice().ID; got != 111 {
		t.Fatalf("rejected rotation still changed the local device id to %d", got)
	}
}
