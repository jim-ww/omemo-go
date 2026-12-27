package omemo

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"sync"
	"sync/atomic"

	"github.com/jim-ww/omemo-go/internal/signal"
)

// DefaultPreKeyCount is how many one-time prekeys GenerateOneTimePreKeys
// generates when asked for the recommended pool size.
const DefaultPreKeyCount = 100

// MinPreKeyCount is OMEMO's minimum bundle prekey count; NeedsMorePreKeys
// reports true once the stored pool drops to or below this.
const MinPreKeyCount = 25

// Manager is the high-level OMEMO protocol state machine. It owns device,
// session, bundle and trust state, and is the only type applications need to
// call: X3DH and the Double Ratchet are never invoked directly by callers.
//
// A Manager is safe for concurrent use. Session state is guarded per remote
// device, so encrypting or decrypting for different devices proceeds
// independently.
type Manager struct {
	store     Store
	transport Transport
	protocol  Protocol

	identityKey []byte
	localDevice atomic.Pointer[Device] // RotateDeviceID replaces it

	trustResolver TrustResolver

	locksMu sync.Mutex
	locks   map[Device]*deviceLock

	// heartbeatKeys is, per device, the ratchet key a heartbeat was last
	// called for, so one is called for once per sending chain.
	heartbeatMu   sync.Mutex
	heartbeatKeys map[Device][]byte
}

// deviceLock guards one remote device's session state; users counts who
// holds it or waits for it, under Manager.locksMu.
type deviceLock struct {
	mu    sync.Mutex
	users int
}

// HeartbeatCounter is the message number in its sending chain from which a
// message calls for a heartbeat (XEP-0384 §6).
const HeartbeatCounter = 53

// Option configures optional Manager behavior.
type Option func(*Manager)

// WithTrustResolver installs a callback consulted for recipient devices
// whose identity key has no trust decision yet. Without one, encrypting to
// such a device fails with ErrUntrustedDevice.
func WithTrustResolver(r TrustResolver) Option {
	return func(m *Manager) { m.trustResolver = r }
}

// NewManager loads this device's identity from store and returns a ready
// Manager for protocol. Call InitIdentity first if this is a fresh Store.
//
// protocol MUST match whatever protocol InitIdentity was called with for
// store - a Store is expected to be scoped to exactly one protocol (an
// account speaking both maintains two separate Store instances, one per
// protocol, each its own device identity and prekey pool).
func NewManager(ctx context.Context, store Store, transport Transport, protocol Protocol, opts ...Option) (*Manager, error) {
	idKey, err := store.IdentityKeyPair(ctx)
	if err != nil {
		return nil, fmt.Errorf("load identity key: %w", err)
	}
	dev, err := store.LocalDevice(ctx)
	if err != nil {
		return nil, fmt.Errorf("load local device: %w", err)
	}

	m := &Manager{
		store:       store,
		transport:   transport,
		protocol:    protocol,
		identityKey: idKey,
		locks:       make(map[Device]*deviceLock),

		heartbeatKeys: make(map[Device][]byte),
	}
	m.localDevice.Store(&dev)
	for _, opt := range opts {
		opt(m)
	}
	return m, nil
}

// InitIdentity generates a fresh identity key pair and device ID and stores
// them, along with an initial signed prekey and one-time prekey pool. It
// MUST be called exactly once for a new Store, before NewManager, with the
// same protocol NewManager will later be called with.
func InitIdentity(ctx context.Context, store Store, jid string, deviceID DeviceID, protocol Protocol) error {
	// Rejected rather than silently clamped: an out-of-range ID here is a
	// caller generating device IDs over the full uint32 range, and a
	// clamped-but-accepted identity would hide that bug until some peer's
	// libsignal client started dropping whole messages. See MaxDeviceID.
	if !deviceID.Valid() {
		return fmt.Errorf("%w: %d", ErrInvalidDeviceID, deviceID)
	}
	idKey, err := signal.GenerateIdentityKey(signal.Protocol(protocol))
	if err != nil {
		return fmt.Errorf("generate identity key: %w", err)
	}
	if err := store.SetIdentityKeyPair(ctx, idKey); err != nil {
		return fmt.Errorf("store identity key: %w", err)
	}
	if err := store.SetLocalDevice(ctx, Device{JID: jid, ID: deviceID}); err != nil {
		return fmt.Errorf("store local device: %w", err)
	}

	spkPub, spkPriv, spkSig, err := signal.GenerateSignedPreKey(signal.Protocol(protocol), idKey)
	if err != nil {
		return fmt.Errorf("generate signed prekey: %w", err)
	}
	if err := store.RotateSignedPreKey(ctx, SignedPreKeyRecord{ID: 1, Public: spkPub, Private: spkPriv, Signature: spkSig}); err != nil {
		return fmt.Errorf("store signed prekey: %w", err)
	}

	return generateOneTimePreKeys(ctx, store, DefaultPreKeyCount)
}

// lockDevice locks dev's session state until the returned func is called.
// Its lock is kept only while someone holds or waits for it: device IDs come
// from whoever sends a message, so there is no end of them.
func (m *Manager) lockDevice(dev Device) (unlock func()) {
	m.locksMu.Lock()
	l, ok := m.locks[dev]
	if !ok {
		l = &deviceLock{}
		m.locks[dev] = l
	}
	l.users++
	m.locksMu.Unlock()
	l.mu.Lock()

	return func() {
		l.mu.Unlock()
		m.locksMu.Lock()
		defer m.locksMu.Unlock()
		if l.users--; l.users == 0 {
			delete(m.locks, dev)
		}
	}
}

// LocalDevice returns this Manager's own device identity.
func (m *Manager) LocalDevice() Device { return *m.localDevice.Load() }

// Bundle builds this device's currently published bundle from the identity
// and prekey state held in the Store, for publishing via PublishBundle.
func (m *Manager) Bundle(ctx context.Context) (Bundle, error) {
	spk, err := m.store.CurrentSignedPreKey(ctx)
	if err != nil {
		return Bundle{}, fmt.Errorf("load signed prekey: %w", err)
	}
	preKeyRecs, err := m.store.PreKeys(ctx)
	if err != nil {
		return Bundle{}, fmt.Errorf("load prekeys: %w", err)
	}

	preKeys := make([]PreKey, len(preKeyRecs))
	for i, r := range preKeyRecs {
		preKeys[i] = PreKey{ID: r.ID, Public: r.Public}
	}

	pub, err := signal.IdentityPublicKey(signal.Protocol(m.protocol), m.identityKey)
	if err != nil {
		return Bundle{}, fmt.Errorf("derive identity public key: %w", err)
	}

	return Bundle{
		Device:      m.LocalDevice(),
		IdentityKey: pub,
		SignedPreKey: SignedPreKey{
			ID:        spk.ID,
			Public:    spk.Public,
			Signature: spk.Signature,
		},
		PreKeys: preKeys,
	}, nil
}

// PublishBundle publishes this device's current bundle via Transport.
func (m *Manager) PublishBundle(ctx context.Context) error {
	bundle, err := m.Bundle(ctx)
	if err != nil {
		return err
	}
	return m.transport.PublishBundle(ctx, bundle)
}

// RotateSignedPreKey generates a new signed prekey, demoting the current one
// to stale for its rotation grace period. OMEMO recommends doing this every
// one to four weeks; the caller decides the schedule.
func (m *Manager) RotateSignedPreKey(ctx context.Context) error {
	nextID, err := m.nextSignedPreKeyID(ctx)
	if err != nil {
		return err
	}

	spkPub, spkPriv, spkSig, err := signal.GenerateSignedPreKey(signal.Protocol(m.protocol), m.identityKey)
	if err != nil {
		return fmt.Errorf("generate signed prekey: %w", err)
	}
	return m.store.RotateSignedPreKey(ctx, SignedPreKeyRecord{ID: nextID, Public: spkPub, Private: spkPriv, Signature: spkSig})
}

func (m *Manager) nextSignedPreKeyID(ctx context.Context) (uint32, error) {
	cur, err := m.store.CurrentSignedPreKey(ctx)
	if err != nil {
		return 0, fmt.Errorf("load signed prekey: %w", err)
	}
	return cur.ID + 1, nil
}

// GenerateOneTimePreKeys generates n new one-time prekeys and adds them to
// the pool.
func (m *Manager) GenerateOneTimePreKeys(ctx context.Context, n int) error {
	return generateOneTimePreKeys(ctx, m.store, n)
}

func generateOneTimePreKeys(ctx context.Context, store PreKeyStore, n int) error {
	recs := make([]PreKeyRecord, 0, n)
	for i := 0; i < n; i++ {
		id, err := store.NextPreKeyID(ctx)
		if err != nil {
			return fmt.Errorf("allocate prekey id: %w", err)
		}
		pub, priv, err := signal.GenerateOneTimePreKey()
		if err != nil {
			return fmt.Errorf("generate one-time prekey: %w", err)
		}
		recs = append(recs, PreKeyRecord{ID: id, Public: pub, Private: priv})
	}
	return store.PutPreKeys(ctx, recs)
}

// NeedsMorePreKeys reports whether the one-time prekey pool has dropped to
// or below OMEMO's minimum bundle size and should be topped up (followed by
// PublishBundle - note the bundle itself only ever advertises the pool the
// Store holds; the caller's Transport.PublishBundle is expected to publish
// the full current pool, not just what Bundle returns).
func (m *Manager) NeedsMorePreKeys(ctx context.Context) (bool, error) {
	count, err := m.store.PreKeyCount(ctx)
	if err != nil {
		return false, fmt.Errorf("count prekeys: %w", err)
	}
	return count <= MinPreKeyCount, nil
}

// SyncDevices refreshes the known device list for jid via Transport and
// stores it.
func (m *Manager) SyncDevices(ctx context.Context, jid string) error {
	list, err := m.transport.FetchDeviceList(ctx, jid)
	if err != nil {
		return fmt.Errorf("fetch device list for %s: %w", jid, err)
	}
	return m.store.SetDevices(ctx, jid, list.Devices)
}

// KnownDevices returns the device list currently cached for jid, without
// touching the network - what the next EncryptMessage to jid would actually
// encrypt for. Callers use it to tell "we have no devices for this peer"
// apart from "we have a stale set", which an encrypt that succeeds against
// the wrong devices otherwise makes indistinguishable.
func (m *Manager) KnownDevices(ctx context.Context, jid string) ([]DeviceID, error) {
	return m.store.Devices(ctx, jid)
}

func (m *Manager) devicesFor(ctx context.Context, jid string) ([]DeviceID, error) {
	devices, err := m.store.Devices(ctx, jid)
	if err != nil {
		return nil, fmt.Errorf("load devices for %s: %w", jid, err)
	}
	if len(devices) > 0 {
		return devices, nil
	}
	if err := m.SyncDevices(ctx, jid); err != nil {
		return nil, err
	}
	return m.store.Devices(ctx, jid)
}

// EncryptMessage encrypts plaintext for every known device of jid, plus every
// other known device of the local account (so the sender's own other
// clients, e.g. a phone, can decrypt messages sent from this device),
// creating sessions as needed. It is best-effort: a failure for one
// recipient device does not prevent encrypting for the others. The returned
// error is non-nil only if no recipient could be encrypted for at all;
// per-device failures are always reported in the returned slice.
func (m *Manager) EncryptMessage(ctx context.Context, jid string, plaintext []byte) (*EncryptedMessage, []DeviceError, error) {
	return m.encrypt(ctx, []string{jid}, plaintext)
}

// EncryptMessageTo is EncryptMessage for several recipients at once, as a
// group chat needs: one payload, its key wrapped for every known device of
// each of jids and of the local account. A recipient whose device list
// can't be had is reported in the returned slice, as a DeviceError with a
// zero device ID, rather than failing the others.
func (m *Manager) EncryptMessageTo(ctx context.Context, jids []string, plaintext []byte) (*EncryptedMessage, []DeviceError, error) {
	return m.encrypt(ctx, jids, plaintext)
}

// EncryptKeyTransport builds a key-transport message: it establishes or
// refreshes sessions with every known device of jid (and the local
// account's other devices), carrying no message body. Applications
// typically send this proactively to warm sessions ahead of an actual
// message, or to recover from a broken session.
func (m *Manager) EncryptKeyTransport(ctx context.Context, jid string) (*EncryptedMessage, []DeviceError, error) {
	return m.encrypt(ctx, []string{jid}, nil)
}

// EncryptKeyTransportTo is EncryptKeyTransport for several recipients at
// once, see EncryptMessageTo.
func (m *Manager) EncryptKeyTransportTo(ctx context.Context, jids []string) (*EncryptedMessage, []DeviceError, error) {
	return m.encrypt(ctx, jids, nil)
}

// EncryptKeyTransportFor is a key-transport message for dev alone: what
// answers a device that just built a session with us, or a heartbeat
// (XEP-0384 §6), neither of which is meant for any other device. A session
// with dev is built first if there is none. Being key material only, it
// goes to a device whose trust is undecided too, though not to a blocked
// one (§8).
func (m *Manager) EncryptKeyTransportFor(ctx context.Context, dev Device) (*EncryptedMessage, error) {
	keyMaterial, _, _, err := signal.EncryptPayload(signal.Protocol(m.protocol), nil)
	if err != nil {
		return nil, fmt.Errorf("encrypt payload: %w", err)
	}
	key, err := m.encryptForDeviceAs(ctx, dev, keyMaterial, true)
	if err != nil {
		return nil, err
	}
	return &EncryptedMessage{Sender: m.LocalDevice(), Keys: []RecipientKey{key}}, nil
}

// ResetSession discards any session (good or broken) held with dev, so the
// next message to or from it forces a brand-new session via a fresh X3DH
// handshake against dev's currently-published bundle, instead of continuing
// to use a session that decrypt/encrypt calls have started failing against.
// A session going bad on our end (e.g. our own session storage was wiped)
// isn't something the far side can detect on its own - it keeps sending
// ordinary ratchet messages against a session we no longer recognize, which
// DecryptMessage can only ever fail with ErrUnknownSession, forever, until
// something forces a rebuild. Callers should follow this with
// EncryptKeyTransport to dev's JID, so the far side also picks up the new
// session instead of continuing to encrypt against the one just discarded.
func (m *Manager) ResetSession(ctx context.Context, dev Device) error {
	defer m.lockDevice(dev)()

	if err := m.store.DeleteSession(ctx, dev); err != nil {
		return fmt.Errorf("reset session for %s device %d: %w", dev.JID, dev.ID, err)
	}
	return nil
}

// recipientDevices returns the known devices of each of jids, plus the
// local account's other known devices, so a sent message can be decrypted
// by the sender's own other clients too. With a single recipient, failing
// to know its devices is an error; with several, it is reported for that
// recipient alone (a zero device ID) and the others still get theirs.
func (m *Manager) recipientDevices(ctx context.Context, jids []string) ([]Device, []DeviceError, error) {
	var devices []Device
	var failed []DeviceError
	seen := map[string]bool{}
	for _, jid := range jids {
		if seen[jid] {
			continue
		}
		seen[jid] = true
		deviceIDs, err := m.devicesFor(ctx, jid)
		if err != nil {
			if len(jids) == 1 {
				return nil, nil, err
			}
			failed = append(failed, DeviceError{Device: Device{JID: jid}, Err: err})
			continue
		}
		for _, id := range deviceIDs {
			devices = append(devices, Device{JID: jid, ID: id})
		}
	}

	if seen[m.LocalDevice().JID] {
		return devices, failed, nil
	}
	// Best-effort: not knowing our own other devices shouldn't block sending
	// to the actual recipients, so a fetch failure here is silently ignored
	// rather than propagated.
	ownIDs, err := m.devicesFor(ctx, m.LocalDevice().JID)
	if err != nil {
		return devices, failed, nil
	}
	for _, id := range ownIDs {
		devices = append(devices, Device{JID: m.LocalDevice().JID, ID: id})
	}
	return devices, failed, nil
}

func (m *Manager) encrypt(ctx context.Context, jids []string, plaintext []byte) (*EncryptedMessage, []DeviceError, error) {
	keyMaterial, iv, ciphertext, err := signal.EncryptPayload(signal.Protocol(m.protocol), plaintext)
	if err != nil {
		return nil, nil, fmt.Errorf("encrypt payload: %w", err)
	}
	if plaintext == nil {
		ciphertext = nil
		iv = nil
	}
	return m.encryptKeyMaterial(ctx, jids, keyMaterial, iv, ciphertext)
}

// EncryptTransportKey is a key transport to every known device of jid (and
// the local account's other devices) whose key the application keeps, to
// encrypt something sent outside the message: a Jingle file transfer's
// stream (XEP-0396). It returns the message, carrying the IV, and the
// 16-byte AES-128-GCM key. Only ProtocolV1 has room for one: in
// ProtocolV2 an empty message carries zeros (XEP-0384 §5.5.3).
func (m *Manager) EncryptTransportKey(ctx context.Context, jid string) (*EncryptedMessage, []byte, []DeviceError, error) {
	if m.protocol != ProtocolV1 {
		return nil, nil, nil, ErrNoTransportKey
	}
	keyMaterial, iv, _, err := signal.EncryptPayload(signal.Protocol(m.protocol), nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("encrypt payload: %w", err)
	}
	msg, deviceErrs, err := m.encryptKeyMaterial(ctx, []string{jid}, keyMaterial, iv, nil)
	if err != nil {
		return nil, nil, deviceErrs, err
	}
	return msg, keyMaterial[:transportKeySize], deviceErrs, nil
}

// transportKeySize is the length of a ProtocolV1 transport key: AES-128.
const transportKeySize = 16

// encryptKeyMaterial wraps keyMaterial for every recipient device of jids,
// in a message carrying iv and ciphertext.
func (m *Manager) encryptKeyMaterial(ctx context.Context, jids []string, keyMaterial, iv, ciphertext []byte) (*EncryptedMessage, []DeviceError, error) {
	devices, deviceErrs, err := m.recipientDevices(ctx, jids)
	if err != nil {
		return nil, nil, err
	}

	msg := &EncryptedMessage{Sender: m.LocalDevice(), Payload: ciphertext, IV: iv}

	for _, dev := range devices {
		if dev == m.LocalDevice() {
			continue
		}

		key, err := m.encryptForDevice(ctx, dev, keyMaterial)
		if err != nil {
			deviceErrs = append(deviceErrs, DeviceError{Device: dev, Err: err})
			continue
		}
		msg.Keys = append(msg.Keys, key)
	}

	if len(msg.Keys) == 0 {
		return nil, deviceErrs, ErrNoRecipients
	}
	return msg, deviceErrs, nil
}

func (m *Manager) encryptForDevice(ctx context.Context, dev Device, keyMaterial []byte) (RecipientKey, error) {
	return m.encryptForDeviceAs(ctx, dev, keyMaterial, false)
}

// encryptForDeviceAs is encryptForDevice, for key material alone when
// keyOnly: then only a blocked device is refused.
func (m *Manager) encryptForDeviceAs(ctx context.Context, dev Device, keyMaterial []byte, keyOnly bool) (RecipientKey, error) {
	defer m.lockDevice(dev)()

	sess, kx, err := m.getOrCreateActiveSession(ctx, dev)
	if err != nil {
		return RecipientKey{}, fmt.Errorf("establish session: %w", err)
	}

	idKey, ok, err := m.store.RemoteIdentityKey(ctx, dev)
	if err != nil {
		return RecipientKey{}, fmt.Errorf("load identity key: %w", err)
	}
	if !ok {
		return RecipientKey{}, fmt.Errorf("no known identity key for device")
	}
	if keyOnly {
		if state, err := m.store.Trust(ctx, dev, idKey); err != nil {
			return RecipientKey{}, fmt.Errorf("load trust state: %w", err)
		} else if state == TrustUntrusted {
			return RecipientKey{}, ErrBlockedDevice
		}
	} else if err := m.checkTrust(ctx, dev, idKey); err != nil {
		return RecipientKey{}, err
	}

	data, err := sess.Encrypt(keyMaterial)
	if err != nil {
		return RecipientKey{}, fmt.Errorf("ratchet encrypt: %w", err)
	}
	if err := m.putSession(ctx, dev, sess); err != nil {
		return RecipientKey{}, err
	}

	return RecipientKey{Device: dev.ID, Data: data, KeyExchange: kx}, nil
}

// checkTrust enforces the trust decision for identityKey as dev's,
// consulting the configured TrustResolver for an undecided device and
// persisting the outcome. Caller MUST hold dev's device lock.
func (m *Manager) checkTrust(ctx context.Context, dev Device, identityKey []byte) error {
	state, err := m.store.Trust(ctx, dev, identityKey)
	if err != nil {
		return fmt.Errorf("load trust state: %w", err)
	}

	switch state {
	case TrustTrusted:
		return nil
	case TrustUntrusted:
		return ErrBlockedDevice
	}

	if m.trustResolver == nil {
		return ErrUntrustedDevice
	}
	if err := m.trustResolver(ctx, dev, identityKey); err != nil {
		return err
	}
	return m.store.SetTrust(ctx, dev, identityKey, TrustTrusted)
}

// getOrCreateActiveSession returns an existing session for dev, or
// establishes a new one by fetching dev's bundle and performing X3DH. kx is
// non-nil only when a new session was just created, and must accompany the
// first message sent under it.
func (m *Manager) getOrCreateActiveSession(ctx context.Context, dev Device) (sess *signal.Session, kx *KeyExchange, err error) {
	if data, ok, err := m.store.Session(ctx, dev); err != nil {
		return nil, nil, fmt.Errorf("load session: %w", err)
	} else if ok {
		sess, err := signal.LoadSession(signal.Protocol(m.protocol), data)
		return sess, nil, err
	}

	bundle, err := m.transport.FetchBundle(ctx, dev)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch bundle: %w", err)
	}
	if len(bundle.PreKeys) == 0 {
		return nil, nil, fmt.Errorf("peer bundle has no one-time prekeys available")
	}
	// A random one (XEP-0384 §5.4): two devices building sessions with the
	// same bundle at once would otherwise both pick the first, and the
	// later one's key exchange would fail.
	pick, err := rand.Int(rand.Reader, big.NewInt(int64(len(bundle.PreKeys))))
	if err != nil {
		return nil, nil, fmt.Errorf("pick a one-time prekey: %w", err)
	}
	preKey := bundle.PreKeys[pick.Int64()]

	sess, ekPub, err := signal.NewActiveSession(
		signal.Protocol(m.protocol), m.identityKey, bundle.IdentityKey, bundle.SignedPreKey.Public, bundle.SignedPreKey.Signature, preKey.Public,
		bundle.SignedPreKey.ID, preKey.ID, uint32(m.LocalDevice().ID),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("X3DH: %w", err)
	}

	if err := m.store.PutRemoteIdentityKey(ctx, dev, bundle.IdentityKey); err != nil {
		return nil, nil, fmt.Errorf("store identity key: %w", err)
	}

	ownPub, err := signal.IdentityPublicKey(signal.Protocol(m.protocol), m.identityKey)
	if err != nil {
		return nil, nil, fmt.Errorf("derive identity public key: %w", err)
	}

	return sess, &KeyExchange{
		IdentityKey:    ownPub,
		EphemeralKey:   ekPub,
		SignedPreKeyID: bundle.SignedPreKey.ID,
		PreKeyID:       preKey.ID,
	}, nil
}

func (m *Manager) putSession(ctx context.Context, dev Device, sess *signal.Session) error {
	data, err := sess.Marshal()
	if err != nil {
		return fmt.Errorf("marshal session: %w", err)
	}
	if err := m.store.PutSession(ctx, dev, data); err != nil {
		return fmt.Errorf("store session: %w", err)
	}
	return nil
}

// Decrypted is what decrypting a message gives.
type Decrypted struct {
	// Plaintext is the message's payload, nil for a key transport.
	Plaintext []byte
	// KeyExchange is set when the message built a new session with its
	// sender, who should be answered with an empty message
	// (EncryptKeyTransportFor) so it stops sending key exchanges
	// (XEP-0384 §6).
	KeyExchange bool
	// Heartbeat is set for the first message of its sender's sending chain
	// numbered HeartbeatCounter or more: it should be answered with an
	// empty message, which moves the ratchet on (XEP-0384 §6).
	Heartbeat bool
	// TransportKey is a ProtocolV1 key transport's AES-128-GCM key, for
	// what it was sent to encrypt with the message's IV (XEP-0396); nil
	// for a message with a payload and in ProtocolV2.
	TransportKey []byte
}

// DecryptMessage decrypts an incoming EncryptedMessage; see Decrypt.
//
// The returned plaintext is nil for a key-transport message.
func (m *Manager) DecryptMessage(ctx context.Context, msg *EncryptedMessage) ([]byte, error) {
	d, err := m.Decrypt(ctx, msg)
	return d.Plaintext, err
}

// Decrypt decrypts an incoming EncryptedMessage, saying what it calls for
// besides. If msg carries a KeyExchange for this device, a new session is
// established as the responding party; otherwise an existing session is
// required.
func (m *Manager) Decrypt(ctx context.Context, msg *EncryptedMessage) (Decrypted, error) {
	var key *RecipientKey
	for i := range msg.Keys {
		if msg.Keys[i].Device == m.LocalDevice().ID {
			key = &msg.Keys[i]
			break
		}
	}
	if key == nil {
		return Decrypted{}, ErrOwnDeviceKeyMissing
	}

	defer m.lockDevice(msg.Sender)()

	sess, dataToDecrypt, kx, err := m.getOrCreateSessionForIncoming(ctx, msg.Sender, key)
	if err != nil {
		return Decrypted{}, fmt.Errorf("establish session: %w", err)
	}

	keyMaterial, err := sess.Decrypt(dataToDecrypt)
	if err != nil {
		return Decrypted{}, fmt.Errorf("ratchet decrypt: %w", err)
	}
	if kx != nil {
		// Only now that the message proved genuine: anyone can name our
		// published prekeys in a key exchange that isn't.
		if _, err := m.store.ConsumePreKey(ctx, kx.preKeyID); err != nil {
			return Decrypted{}, fmt.Errorf("establish session: consume one-time prekey %d: %w", kx.preKeyID, err)
		}
		if err := m.store.PutRemoteIdentityKey(ctx, msg.Sender, kx.identityKey); err != nil {
			return Decrypted{}, fmt.Errorf("establish session: store identity key: %w", err)
		}
	}
	if err := m.putSession(ctx, msg.Sender, sess); err != nil {
		return Decrypted{}, err
	}

	d := Decrypted{KeyExchange: key.KeyExchange != nil, Heartbeat: m.callsForHeartbeat(msg.Sender, dataToDecrypt)}
	if msg.Payload == nil {
		if m.protocol == ProtocolV1 && len(keyMaterial) >= transportKeySize {
			d.TransportKey = keyMaterial[:transportKeySize]
		}
		return d, nil
	}
	d.Plaintext, err = signal.DecryptPayload(signal.Protocol(m.protocol), keyMaterial, msg.IV, msg.Payload)
	if err != nil {
		return Decrypted{}, fmt.Errorf("decrypt payload: %w", err)
	}
	return d, nil
}

// callsForHeartbeat reports whether data, a message from sender that just
// decrypted, is the first of its sending chain numbered HeartbeatCounter or
// more.
func (m *Manager) callsForHeartbeat(sender Device, data []byte) bool {
	counter, ratchetKey, err := signal.Header(signal.Protocol(m.protocol), data)
	if err != nil || counter < HeartbeatCounter {
		return false
	}
	m.heartbeatMu.Lock()
	defer m.heartbeatMu.Unlock()
	if bytes.Equal(m.heartbeatKeys[sender], ratchetKey) {
		return false
	}
	m.heartbeatKeys[sender] = bytes.Clone(ratchetKey)
	return true
}

// incomingKeyExchange is what a key exchange's session was built from, to
// be committed to the store once its message has decrypted.
type incomingKeyExchange struct {
	preKeyID    uint32
	identityKey []byte
}

// getOrCreateSessionForIncoming returns a session ready to decrypt key.Data
// (or, for ProtocolV1 first messages, the bytes actually returned as
// dataToDecrypt - the embedded WhisperMessage, not the outer
// PreKeyWhisperMessage envelope key.Data itself is). kx is set for a new
// session; nothing in the store has changed for it yet.
func (m *Manager) getOrCreateSessionForIncoming(ctx context.Context, sender Device, key *RecipientKey) (sess *signal.Session, dataToDecrypt []byte, kx *incomingKeyExchange, err error) {
	if key.KeyExchange == nil {
		data, ok, err := m.store.Session(ctx, sender)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("load session: %w", err)
		}
		if !ok {
			return nil, nil, nil, ErrUnknownSession
		}
		sess, err = signal.LoadSession(signal.Protocol(m.protocol), data)
		return sess, key.Data, nil, err
	}

	var signedPreKeyID, preKeyID uint32
	if m.protocol == ProtocolV1 {
		signedPreKeyID, preKeyID, err = signal.PeekLegacyPreKeyIDs(key.Data)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parsing legacy prekey message: %w", err)
		}
	} else {
		signedPreKeyID, preKeyID = key.KeyExchange.SignedPreKeyID, key.KeyExchange.PreKeyID
	}
	spk, err := m.signedPreKeyByID(ctx, signedPreKeyID)
	if err != nil {
		return nil, nil, nil, err
	}
	preKey, err := m.preKeyByID(ctx, preKeyID)
	if err != nil {
		return nil, nil, nil, err
	}

	identityKey := key.KeyExchange.IdentityKey
	dataToDecrypt = key.Data
	if m.protocol == ProtocolV1 {
		sess, identityKey, dataToDecrypt, err = signal.NewPassiveSessionFromPreKeyBlob(m.identityKey, spk.Public, spk.Private, preKey.Private, key.Data)
	} else {
		sess, err = signal.NewPassiveSession(m.identityKey, identityKey, spk.Public, spk.Private, preKey.Private, key.KeyExchange.EphemeralKey)
	}
	if err != nil {
		return nil, nil, nil, fmt.Errorf("X3DH: %w", err)
	}
	return sess, dataToDecrypt, &incomingKeyExchange{preKeyID: preKeyID, identityKey: identityKey}, nil
}

// preKeyByID finds a one-time prekey without consuming it.
func (m *Manager) preKeyByID(ctx context.Context, id uint32) (PreKeyRecord, error) {
	recs, err := m.store.PreKeys(ctx)
	if err != nil {
		return PreKeyRecord{}, fmt.Errorf("load one-time prekeys: %w", err)
	}
	for _, rec := range recs {
		if rec.ID == id {
			return rec, nil
		}
	}
	return PreKeyRecord{}, fmt.Errorf("one-time prekey %d: %w", id, ErrPreKeyNotFound)
}

func (m *Manager) signedPreKeyByID(ctx context.Context, id uint32) (SignedPreKeyRecord, error) {
	cur, err := m.store.CurrentSignedPreKey(ctx)
	if err != nil {
		return SignedPreKeyRecord{}, fmt.Errorf("load signed prekey: %w", err)
	}
	if cur.ID == id {
		return cur, nil
	}

	stale, ok, err := m.store.StaleSignedPreKey(ctx)
	if err != nil {
		return SignedPreKeyRecord{}, fmt.Errorf("load stale signed prekey: %w", err)
	}
	if ok && stale.ID == id {
		return stale, nil
	}

	return SignedPreKeyRecord{}, fmt.Errorf("unknown signed prekey id %d", id)
}

// RotateDeviceID replaces this account's own device ID with newID, keeping
// the identity key pair (and therefore the fingerprint peers may already
// have verified), the prekey pool and every established session intact. It
// exists for one specific repair: an identity created with a device ID
// outside OMEMO's permitted range (see MaxDeviceID), which no
// libsignal-based peer can address, has to be re-numbered rather than
// re-keyed - regenerating the identity key would reset trust for every peer
// and lose every session for a problem that is only ever about the number.
//
// Every session is discarded, however, and that is not optional: a peer
// addresses its half of a session by OUR device ID, so after re-numbering,
// messages we sent over a surviving session would name a sender device the
// peer has no session for and could only ever fail to decrypt. Dropping
// them forces the next message to each peer to carry a fresh X3DH key
// exchange, which is what lets the far side bind a session to the new ID.
// Trust decisions survive (they are keyed by JID and identity key, which
// don't change), so no peer has to re-verify anything.
//
// Rotation is not complete when this returns. The caller still owns the
// transport-side half, in this order: publish the bundle (so the new device
// is reachable before anyone is told to use it), then publish a device list
// with oldID replaced by newID, then delete oldID's now-orphaned bundle
// node. Peers pick the change up from the device-list push: they stop
// encrypting to oldID and X3DH a fresh session against the new bundle.
//
// Returns ErrInvalidDeviceID if newID is out of range, so a caller
// generating replacements carelessly can't swap one unusable ID for
// another.
func (m *Manager) RotateDeviceID(ctx context.Context, newID DeviceID) error {
	if !newID.Valid() {
		return fmt.Errorf("%w: %d", ErrInvalidDeviceID, newID)
	}
	if newID == m.LocalDevice().ID {
		return nil
	}
	next := Device{JID: m.LocalDevice().JID, ID: newID}
	if err := m.store.SetLocalDevice(ctx, next); err != nil {
		return fmt.Errorf("store rotated local device: %w", err)
	}
	m.localDevice.Store(&next)
	// After the ID is committed, not before: a crash between the two leaves
	// sessions that are merely stale (they rebuild on next use), whereas the
	// reverse order would leave the old ID published with its sessions gone.
	if err := m.store.DeleteAllSessions(ctx); err != nil {
		return fmt.Errorf("discard sessions after device id rotation: %w", err)
	}
	return nil
}
