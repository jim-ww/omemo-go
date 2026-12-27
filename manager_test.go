package omemo_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"

	omemo "github.com/jim-ww/omemo-go"
	"github.com/jim-ww/omemo-go/memstore"
)

// fakeNetwork is a shared in-memory stand-in for XMPP PEP: it holds published
// device lists and bundles that every fakeTransport reads from and writes to.
type fakeNetwork struct {
	mu      sync.Mutex
	devices map[string]omemo.DeviceList
	bundles map[omemo.Device]omemo.Bundle
}

func newFakeNetwork() *fakeNetwork {
	return &fakeNetwork{
		devices: make(map[string]omemo.DeviceList),
		bundles: make(map[omemo.Device]omemo.Bundle),
	}
}

type fakeTransport struct{ net *fakeNetwork }

func (t fakeTransport) FetchDeviceList(_ context.Context, jid string) (omemo.DeviceList, error) {
	t.net.mu.Lock()
	defer t.net.mu.Unlock()
	list, ok := t.net.devices[jid]
	if !ok {
		return omemo.DeviceList{}, errors.New("no device list published for " + jid)
	}
	return list, nil
}

func (t fakeTransport) PublishDeviceList(_ context.Context, list omemo.DeviceList) error {
	t.net.mu.Lock()
	defer t.net.mu.Unlock()
	t.net.devices[list.JID] = list
	return nil
}

func (t fakeTransport) FetchBundle(_ context.Context, dev omemo.Device) (omemo.Bundle, error) {
	t.net.mu.Lock()
	defer t.net.mu.Unlock()
	b, ok := t.net.bundles[dev]
	if !ok {
		return omemo.Bundle{}, errors.New("no bundle published for device")
	}
	return b, nil
}

func (t fakeTransport) PublishBundle(_ context.Context, bundle omemo.Bundle) error {
	t.net.mu.Lock()
	defer t.net.mu.Unlock()
	t.net.bundles[bundle.Device] = bundle
	return nil
}

// protocols is every omemo.Protocol this test file exercises.
var protocols = []omemo.Protocol{omemo.ProtocolV2, omemo.ProtocolV1}

// setup creates a Manager for jid/deviceID speaking protocol, sharing net,
// with all recipient devices auto-trusted so tests can focus on the
// encrypt/decrypt flow.
func setup(t *testing.T, ctx context.Context, net *fakeNetwork, jid string, deviceID omemo.DeviceID, protocol omemo.Protocol) *omemo.Manager {
	t.Helper()

	store := memstore.New()
	if err := omemo.InitIdentity(ctx, store, jid, deviceID, protocol); err != nil {
		t.Fatalf("InitIdentity: %v", err)
	}

	mgr, err := omemo.NewManager(ctx, store, fakeTransport{net: net}, protocol, omemo.WithTrustResolver(
		func(context.Context, omemo.Device, []byte) error { return nil },
	))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	if err := mgr.PublishBundle(ctx); err != nil {
		t.Fatalf("PublishBundle: %v", err)
	}
	if err := (fakeTransport{net: net}).PublishDeviceList(ctx, omemo.DeviceList{JID: jid, Devices: []omemo.DeviceID{deviceID}}); err != nil {
		t.Fatalf("PublishDeviceList: %v", err)
	}

	return mgr
}

func TestEndToEndConversation(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol.String(), func(t *testing.T) { testEndToEndConversation(t, protocol) })
	}
}

func testEndToEndConversation(t *testing.T, protocol omemo.Protocol) {
	ctx := context.Background()
	net := newFakeNetwork()

	alice := setup(t, ctx, net, "alice@example.com", 1, protocol)
	bob := setup(t, ctx, net, "bob@example.com", 1, protocol)

	// Alice's first message to Bob establishes a new session.
	msg, devErrs, err := alice.EncryptMessage(ctx, "bob@example.com", []byte("hello bob"))
	if err != nil {
		t.Fatalf("EncryptMessage: %v", err)
	}
	if len(devErrs) != 0 {
		t.Fatalf("unexpected device errors: %v", devErrs)
	}
	if len(msg.Keys) != 1 || msg.Keys[0].KeyExchange == nil {
		t.Fatalf("expected exactly one recipient key carrying a KeyExchange, got %+v", msg.Keys)
	}

	plaintext, err := bob.DecryptMessage(ctx, msg)
	if err != nil {
		t.Fatalf("DecryptMessage: %v", err)
	}
	if string(plaintext) != "hello bob" {
		t.Fatalf("got %q", plaintext)
	}

	// Bob's reply reuses the now-established session; no new KeyExchange.
	reply, devErrs, err := bob.EncryptMessage(ctx, "alice@example.com", []byte("hi alice"))
	if err != nil {
		t.Fatalf("EncryptMessage (reply): %v", err)
	}
	if len(devErrs) != 0 {
		t.Fatalf("unexpected device errors: %v", devErrs)
	}
	if len(reply.Keys) != 1 || reply.Keys[0].KeyExchange != nil {
		t.Fatalf("expected reply to reuse the session without a KeyExchange, got %+v", reply.Keys)
	}

	plaintext, err = alice.DecryptMessage(ctx, reply)
	if err != nil {
		t.Fatalf("DecryptMessage (reply): %v", err)
	}
	if string(plaintext) != "hi alice" {
		t.Fatalf("got %q", plaintext)
	}

	// A second message from Alice to Bob reuses the same session.
	if _, _, err := alice.EncryptMessage(ctx, "bob@example.com", []byte("second message")); err != nil {
		t.Fatalf("EncryptMessage (second): %v", err)
	}
}

func TestKeyTransport(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol.String(), func(t *testing.T) { testKeyTransport(t, protocol) })
	}
}

func testKeyTransport(t *testing.T, protocol omemo.Protocol) {
	ctx := context.Background()
	net := newFakeNetwork()

	alice := setup(t, ctx, net, "alice@example.com", 1, protocol)
	bob := setup(t, ctx, net, "bob@example.com", 1, protocol)

	msg, devErrs, err := alice.EncryptKeyTransport(ctx, "bob@example.com")
	if err != nil {
		t.Fatalf("EncryptKeyTransport: %v", err)
	}
	if len(devErrs) != 0 {
		t.Fatalf("unexpected device errors: %v", devErrs)
	}
	if msg.Payload != nil {
		t.Fatalf("key-transport message must carry no payload, got %v", msg.Payload)
	}

	plaintext, err := bob.DecryptMessage(ctx, msg)
	if err != nil {
		t.Fatalf("DecryptMessage: %v", err)
	}
	if plaintext != nil {
		t.Fatalf("key-transport message should decrypt to nil plaintext, got %q", plaintext)
	}
}

func TestUntrustedDeviceIsSkipped(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol.String(), func(t *testing.T) { testUntrustedDeviceIsSkipped(t, protocol) })
	}
}

func testUntrustedDeviceIsSkipped(t *testing.T, protocol omemo.Protocol) {
	ctx := context.Background()
	net := newFakeNetwork()

	store := memstore.New()
	if err := omemo.InitIdentity(ctx, store, "alice@example.com", 1, protocol); err != nil {
		t.Fatalf("InitIdentity: %v", err)
	}
	// No TrustResolver configured: any undecided device must be refused.
	alice, err := omemo.NewManager(ctx, store, fakeTransport{net: net}, protocol)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := alice.PublishBundle(ctx); err != nil {
		t.Fatalf("PublishBundle: %v", err)
	}

	bob := setup(t, ctx, net, "bob@example.com", 1, protocol)
	_ = bob

	_, devErrs, err := alice.EncryptMessage(ctx, "bob@example.com", []byte("hi"))
	if !errors.Is(err, omemo.ErrNoRecipients) {
		t.Fatalf("expected ErrNoRecipients, got %v", err)
	}
	if len(devErrs) != 1 || !errors.Is(devErrs[0].Err, omemo.ErrUntrustedDevice) {
		t.Fatalf("expected one ErrUntrustedDevice, got %v", devErrs)
	}
}

func TestEncryptMessageTo(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol.String(), func(t *testing.T) { testEncryptMessageTo(t, protocol) })
	}
}

// testEncryptMessageTo checks one message encrypted for several recipients
// is readable by each of them and by the sender's other device, and that a
// recipient with no device list only costs that recipient.
func testEncryptMessageTo(t *testing.T, protocol omemo.Protocol) {
	ctx := context.Background()
	net := newFakeNetwork()

	alice := setup(t, ctx, net, "alice@example.com", 1, protocol)
	// Distinct device IDs: legacy OMEMO keys name a device by its ID alone.
	bob := setup(t, ctx, net, "bob@example.com", 11, protocol)
	carol := setup(t, ctx, net, "carol@example.com", 12, protocol)
	alicePhone := setup(t, ctx, net, "alice@example.com", 2, protocol)
	if err := (fakeTransport{net: net}).PublishDeviceList(ctx, omemo.DeviceList{JID: "alice@example.com", Devices: []omemo.DeviceID{1, 2}}); err != nil {
		t.Fatal(err)
	}

	msg, devErrs, err := alice.EncryptMessageTo(ctx, []string{"bob@example.com", "carol@example.com", "dave@example.com", "bob@example.com"}, []byte("hello all"))
	if err != nil {
		t.Fatalf("EncryptMessageTo: %v", err)
	}
	if len(devErrs) != 1 || devErrs[0].Device.JID != "dave@example.com" || devErrs[0].Device.ID != 0 {
		t.Fatalf("device errors = %v, want one for dave", devErrs)
	}
	if len(msg.Keys) != 3 {
		t.Fatalf("keys = %d, want bob's, carol's and alice's other device's", len(msg.Keys))
	}
	for name, mgr := range map[string]*omemo.Manager{"bob": bob, "carol": carol, "alice's phone": alicePhone} {
		pt, err := mgr.DecryptMessage(ctx, msg)
		if err != nil {
			t.Fatalf("%s decrypting: %v", name, err)
		}
		if string(pt) != "hello all" {
			t.Errorf("%s read %q", name, pt)
		}
	}

	kt, _, err := alice.EncryptKeyTransportTo(ctx, []string{"bob@example.com", "carol@example.com"})
	if err != nil || kt.Payload != nil || len(kt.Keys) != 3 {
		t.Errorf("key transport = %+v, %v", kt, err)
	}
}

// TestRandomPreKey checks a new session picks a random one-time prekey from
// the bundle, not always the same one (XEP-0384 §5.4).
func TestRandomPreKey(t *testing.T) {
	ctx := context.Background()
	net := newFakeNetwork()
	setup(t, ctx, net, "bob@example.com", 1, omemo.ProtocolV2)
	picked := map[uint32]bool{}
	for i := range 8 {
		alice := setup(t, ctx, net, "alice@example.com", omemo.DeviceID(10+i), omemo.ProtocolV2)
		msg, _, err := alice.EncryptMessage(ctx, "bob@example.com", []byte("hi"))
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range msg.Keys {
			if k.KeyExchange != nil {
				picked[k.KeyExchange.PreKeyID] = true
			}
		}
	}
	if len(picked) < 2 {
		t.Errorf("8 sessions all used prekeys %v", picked)
	}
}

// TestEncryptKeyTransportFor checks a key transport for one device carries
// a key for it alone, and that it reads as one.
func TestEncryptKeyTransportFor(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol.String(), func(t *testing.T) {
			ctx := context.Background()
			net := newFakeNetwork()
			alice := setup(t, ctx, net, "alice@example.com", 1, protocol)
			bob := setup(t, ctx, net, "bob@example.com", 1, protocol)
			setup(t, ctx, net, "bob@example.com", 2, protocol)
			if err := (fakeTransport{net: net}).PublishDeviceList(ctx, omemo.DeviceList{JID: "bob@example.com", Devices: []omemo.DeviceID{1, 2}}); err != nil {
				t.Fatal(err)
			}

			msg, err := alice.EncryptKeyTransportFor(ctx, omemo.Device{JID: "bob@example.com", ID: 1})
			if err != nil {
				t.Fatal(err)
			}
			if len(msg.Keys) != 1 || msg.Keys[0].Device != 1 || msg.Payload != nil {
				t.Fatalf("keys %+v, payload %v; want one key, for device 1, and no payload", msg.Keys, msg.Payload)
			}
			if pt, err := bob.DecryptMessage(ctx, msg); err != nil || pt != nil {
				t.Fatalf("DecryptMessage = %q, %v; want a key transport", pt, err)
			}
		})
	}
}

// TestDecryptKeyExchangeAndHeartbeat checks Decrypt says when a message
// built a session, and calls for a heartbeat at the first message numbered
// HeartbeatCounter in a sending chain, once, the chain starting over once
// the heartbeat is answered (XEP-0384 §6).
func TestDecryptKeyExchangeAndHeartbeat(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol.String(), func(t *testing.T) {
			ctx := context.Background()
			net := newFakeNetwork()
			alice := setup(t, ctx, net, "alice@example.com", 1, protocol)
			bob := setup(t, ctx, net, "bob@example.com", 1, protocol)
			aliceDev := omemo.Device{JID: "alice@example.com", ID: 1}

			send := func() omemo.Decrypted {
				t.Helper()
				msg, _, err := alice.EncryptMessage(ctx, "bob@example.com", []byte("hi"))
				if err != nil {
					t.Fatal(err)
				}
				d, err := bob.Decrypt(ctx, msg)
				if err != nil {
					t.Fatal(err)
				}
				return d
			}
			if d := send(); !d.KeyExchange || d.Heartbeat {
				t.Fatalf("first message: %+v, want a key exchange only", d)
			}
			for n := 1; n <= omemo.HeartbeatCounter+1; n++ {
				d := send()
				if d.KeyExchange {
					t.Fatalf("message %d: a key exchange again", n)
				}
				if want := n == omemo.HeartbeatCounter; d.Heartbeat != want {
					t.Fatalf("message %d: heartbeat %v, want %v", n, d.Heartbeat, want)
				}
			}

			beat, err := bob.EncryptKeyTransportFor(ctx, aliceDev)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := alice.Decrypt(ctx, beat); err != nil {
				t.Fatal(err)
			}
			for n := 0; n <= omemo.HeartbeatCounter-1; n++ {
				if d := send(); d.Heartbeat {
					t.Fatalf("message %d after the heartbeat called for another", n)
				}
			}
		})
	}
}

// TestKeyTransportForUndecidedDevice checks a key transport for one device
// goes to a device whose trust is undecided, being key material only, but
// not to a blocked one (XEP-0384 §8).
func TestKeyTransportForUndecidedDevice(t *testing.T) {
	ctx := context.Background()
	net := newFakeNetwork()
	store := memstore.New()
	if err := omemo.InitIdentity(ctx, store, "alice@example.com", 1, omemo.ProtocolV2); err != nil {
		t.Fatal(err)
	}
	alice, err := omemo.NewManager(ctx, store, fakeTransport{net: net}, omemo.ProtocolV2)
	if err != nil {
		t.Fatal(err)
	}
	setup(t, ctx, net, "bob@example.com", 1, omemo.ProtocolV2)
	bob := omemo.Device{JID: "bob@example.com", ID: 1}

	if _, err := alice.EncryptKeyTransportFor(ctx, bob); err != nil {
		t.Fatalf("key transport to an undecided device: %v", err)
	}
	key, ok, err := store.RemoteIdentityKey(ctx, bob)
	if err != nil || !ok {
		t.Fatalf("RemoteIdentityKey: %v, %v", ok, err)
	}
	if err := store.SetTrust(ctx, bob, key, omemo.TrustUntrusted); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.EncryptKeyTransportFor(ctx, bob); !errors.Is(err, omemo.ErrBlockedDevice) {
		t.Fatalf("key transport to a blocked device: %v, want ErrBlockedDevice", err)
	}
}

// TestTrustIsPerContact checks a decision on a key as one contact's says
// nothing about the same key listed among another contact's devices.
func TestTrustIsPerContact(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol.String(), func(t *testing.T) { testTrustIsPerContact(t, protocol) })
	}
}

func testTrustIsPerContact(t *testing.T, protocol omemo.Protocol) {
	ctx := context.Background()
	net := newFakeNetwork()
	store := memstore.New()
	if err := omemo.InitIdentity(ctx, store, "alice@example.com", 1, protocol); err != nil {
		t.Fatal(err)
	}
	alice, err := omemo.NewManager(ctx, store, fakeTransport{net: net}, protocol)
	if err != nil {
		t.Fatal(err)
	}
	setup(t, ctx, net, "bob@example.com", 1, protocol)
	setup(t, ctx, net, "mallory@example.com", 5, protocol)
	bob := omemo.Device{JID: "bob@example.com", ID: 1}
	mallory := omemo.Device{JID: "mallory@example.com", ID: 5}
	planted := omemo.Device{JID: bob.JID, ID: mallory.ID}

	// The server lists Mallory's device as Bob's.
	bundle := net.bundles[mallory]
	bundle.Device = planted
	net.bundles[planted] = bundle
	net.devices[bob.JID] = omemo.DeviceList{JID: bob.JID, Devices: []omemo.DeviceID{bob.ID, planted.ID}}

	// A key transport stores each device's identity key.
	keys := map[omemo.Device][]byte{}
	for _, dev := range []omemo.Device{bob, mallory, planted} {
		if _, err := alice.EncryptKeyTransportFor(ctx, dev); err != nil {
			t.Fatalf("key transport to %v: %v", dev, err)
		}
		key, ok, err := store.RemoteIdentityKey(ctx, dev)
		if err != nil || !ok {
			t.Fatalf("RemoteIdentityKey(%v): %v, %v", dev, ok, err)
		}
		keys[dev] = key
	}
	if !bytes.Equal(keys[planted], keys[mallory]) {
		t.Fatal("the planted device doesn't have Mallory's key")
	}
	for _, dev := range []omemo.Device{bob, mallory} {
		if err := store.SetTrust(ctx, dev, keys[dev], omemo.TrustTrusted); err != nil {
			t.Fatal(err)
		}
	}

	msg, devErrs, err := alice.EncryptMessage(ctx, bob.JID, []byte("for bob only"))
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Keys) != 1 || msg.Keys[0].Device != bob.ID {
		t.Fatalf("encrypted for %d devices, want Bob's own only", len(msg.Keys))
	}
	if len(devErrs) != 1 || devErrs[0].Device != planted || !errors.Is(devErrs[0].Err, omemo.ErrUntrustedDevice) {
		t.Fatalf("device errors %v, want ErrUntrustedDevice for the planted device", devErrs)
	}

	// Blocking the key as Bob's leaves Mallory's own device alone.
	if err := store.SetTrust(ctx, planted, keys[planted], omemo.TrustUntrusted); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.EncryptKeyTransportFor(ctx, planted); !errors.Is(err, omemo.ErrBlockedDevice) {
		t.Fatalf("key transport to the blocked device: %v, want ErrBlockedDevice", err)
	}
	if _, _, err := alice.EncryptMessage(ctx, mallory.JID, []byte("for mallory")); err != nil {
		t.Fatalf("encrypting to Mallory: %v", err)
	}
}

// TestEncryptTransportKey: a ProtocolV1 key transport hands its key to the
// sender and, with the message's IV, to the recipient; ProtocolV2 has no
// room for one.
func TestEncryptTransportKey(t *testing.T) {
	ctx := context.Background()
	net := newFakeNetwork()
	alice := setup(t, ctx, net, "alice@example.com", 1, omemo.ProtocolV1)
	bob := setup(t, ctx, net, "bob@example.com", 1, omemo.ProtocolV1)

	msg, key, devErrs, err := alice.EncryptTransportKey(ctx, "bob@example.com")
	if err != nil || len(devErrs) != 0 {
		t.Fatalf("EncryptTransportKey: %v %v", err, devErrs)
	}
	if len(key) != 16 || len(msg.IV) != 12 || msg.Payload != nil {
		t.Fatalf("key %d bytes, IV %d bytes, payload %v; want 16, 12, none", len(key), len(msg.IV), msg.Payload)
	}
	d, err := bob.Decrypt(ctx, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(d.TransportKey, key) || d.Plaintext != nil {
		t.Fatalf("bob got key %x, plaintext %q; want %x", d.TransportKey, d.Plaintext, key)
	}

	alice2 := setup(t, ctx, net, "carol@example.com", 1, omemo.ProtocolV2)
	setup(t, ctx, net, "dave@example.com", 1, omemo.ProtocolV2)
	if _, _, _, err := alice2.EncryptTransportKey(ctx, "dave@example.com"); !errors.Is(err, omemo.ErrNoTransportKey) {
		t.Fatalf("ProtocolV2: err = %v, want ErrNoTransportKey", err)
	}
}

// TestForgedKeyExchangeChangesNothing: a key exchange whose message doesn't
// decrypt leaves the one-time prekey it names, the sender's session and
// their identity key as they were.
func TestForgedKeyExchangeChangesNothing(t *testing.T) {
	for _, protocol := range protocols {
		t.Run(protocol.String(), func(t *testing.T) {
			ctx := context.Background()
			net := newFakeNetwork()
			alice := setup(t, ctx, net, "alice@example.com", 1, protocol)
			mallory := setup(t, ctx, net, "mallory@example.com", 1, protocol)

			store := memstore.New()
			if err := omemo.InitIdentity(ctx, store, "bob@example.com", 1, protocol); err != nil {
				t.Fatal(err)
			}
			bob, err := omemo.NewManager(ctx, store, fakeTransport{net: net}, protocol)
			if err != nil {
				t.Fatal(err)
			}
			if err := bob.PublishBundle(ctx); err != nil {
				t.Fatal(err)
			}
			if err := (fakeTransport{net: net}).PublishDeviceList(ctx, omemo.DeviceList{JID: "bob@example.com", Devices: []omemo.DeviceID{1}}); err != nil {
				t.Fatal(err)
			}

			genuine, _, err := alice.EncryptMessage(ctx, "bob@example.com", []byte("hi"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := bob.DecryptMessage(ctx, genuine); err != nil {
				t.Fatal(err)
			}
			aliceDev := omemo.Device{JID: "alice@example.com", ID: 1}
			before, err := store.PreKeyCount(ctx)
			if err != nil {
				t.Fatal(err)
			}
			key, _, _ := store.RemoteIdentityKey(ctx, aliceDev)
			sess, _, _ := store.Session(ctx, aliceDev)

			forged, _, err := mallory.EncryptMessage(ctx, "bob@example.com", []byte("junk"))
			if err != nil {
				t.Fatal(err)
			}
			forged.Sender = aliceDev
			data := bytes.Clone(forged.Keys[0].Data)
			data[len(data)-1] ^= 1 // the MAC
			good := forged.Keys[0].Data
			forged.Keys[0].Data = data
			if _, err := bob.DecryptMessage(ctx, forged); err == nil {
				t.Fatal("forged key exchange decrypted")
			}

			if after, _ := store.PreKeyCount(ctx); after != before {
				t.Errorf("%d one-time prekeys left, want %d", after, before)
			}
			if k, _, _ := store.RemoteIdentityKey(ctx, aliceDev); !bytes.Equal(k, key) {
				t.Error("identity key replaced")
			}
			if s, _, _ := store.Session(ctx, aliceDev); !bytes.Equal(s, sess) {
				t.Error("session replaced")
			}

			// The prekey still serves the genuine message, once.
			forged.Sender = omemo.Device{JID: "mallory@example.com", ID: 1}
			forged.Keys[0].Data = good
			if _, err := bob.DecryptMessage(ctx, forged); err != nil {
				t.Fatalf("genuine message after the forged one: %v", err)
			}
			if _, err := bob.DecryptMessage(ctx, forged); !errors.Is(err, omemo.ErrPreKeyNotFound) {
				t.Fatalf("replayed key exchange: err = %v, want ErrPreKeyNotFound", err)
			}
		})
	}
}

// TestRotateDeviceIDWhileDecrypting is for the race detector.
func TestRotateDeviceIDWhileDecrypting(t *testing.T) {
	ctx := context.Background()
	mgr := setup(t, ctx, newFakeNetwork(), "alice@example.com", 1, omemo.ProtocolV2)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 20 {
			if err := mgr.RotateDeviceID(ctx, omemo.DeviceID(i+2)); err != nil {
				t.Error(err)
			}
		}
	})
	for range 20 {
		_, err := mgr.DecryptMessage(ctx, &omemo.EncryptedMessage{Sender: omemo.Device{JID: "bob@example.com", ID: 1}})
		if !errors.Is(err, omemo.ErrOwnDeviceKeyMissing) {
			t.Errorf("err = %v, want ErrOwnDeviceKeyMissing", err)
		}
		mgr.LocalDevice()
	}
	wg.Wait()
	if id := mgr.LocalDevice().ID; id != 21 {
		t.Errorf("device id = %d, want 21", id)
	}
}
