package selfupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"time"
)

const rotationContext = "selfupdate key rotation\n"

// KeyRotation authorizes a new release key and a new serial sequence for
// one product. Expires bounds acceptance, not the lifetime of the new key.
type KeyRotation struct {
	Expires    time.Time `json:"expires"`
	Product    string    `json:"product"`
	ReleaseKey string    `json:"release_key"`
	RecoveryID string    `json:"recovery_id"`
	Generation uint64    `json:"generation"`
}

func (t Trust) checkRecovery() error {
	if len(t.Keys) != 1 || len(t.Keys[0].Public) != ed25519.PublicKeySize || len(t.RecoveryKey) != ed25519.PublicKeySize ||
		t.Keys[0].Public.Equal(t.RecoveryKey) || t.Threshold < 0 || t.Threshold > 1 || t.InsecureSkipSignature {
		return ErrBadTrust
	}
	return nil
}

func (k *KeyRotation) public() (ed25519.PublicKey, error) {
	if k.Product == "" || k.Generation == 0 || k.Generation > maxSerial || k.Expires.IsZero() || k.RecoveryID == "" {
		return nil, fmt.Errorf("%w: incomplete key rotation", ErrBadTrust)
	}
	return ParsePublicKey(k.ReleaseKey)
}

// SignRotation signs a recovery statement with the offline key. It fills
// RecoveryID from the signer. ReleaseKey uses FormatPublicKey.
//
// Create the new release key first, sign the statement offline with a short
// expiry, and deliver it to Resolver.Rotate or Updater.Rotate over a channel
// of its own: a client that does not know the new key cannot read the
// generation of a manifest signed with it. The old key loses its authority
// on every client that accepted the statement, and the serial starts again,
// so publish with the new generation and a serial from one. Put the new key
// and generation into the next build. Clients that have not received the
// statement still trust the old key.
func SignRotation(k KeyRotation, cold ed25519.PrivateKey) ([]byte, error) {
	if len(cold) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKey
	}
	pub, _ := cold.Public().(ed25519.PublicKey)
	k.RecoveryID = KeyID(pub)
	next, err := k.public()
	if err != nil {
		return nil, err
	}
	if next.Equal(pub) {
		return nil, ErrBadTrust
	}
	data, err := json.Marshal(k)
	if err != nil {
		return nil, err
	}
	sigs, err := sign(rotationContext, data, []ed25519.PrivateKey{cold})
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope{Payload: data, Signatures: sigs})
}

func (d *StateData) generation() uint64 {
	if d.Rotation == nil {
		return d.SerialGeneration
	}
	return max(d.SerialGeneration, d.Rotation.Generation)
}

func (k *KeyRotation) matches(product string, t Trust) bool {
	return k.Product == product && t.checkRecovery() == nil && k.RecoveryID == KeyID(t.RecoveryKey) && k.ReleaseKey == FormatPublicKey(t.Keys[0].Public)
}

// EffectiveTrust returns the policy for this state, including revocations.
// Use it before OpenManifest when verifying documents outside Resolver.
func (d *StateData) EffectiveTrust(product string, t Trust) (Trust, error) {
	k := d.Rotation
	if k == nil || k.Generation <= t.Generation {
		return t, nil
	}
	if err := t.checkRecovery(); err != nil {
		return Trust{}, err
	}
	if k.Product != product || k.RecoveryID != KeyID(t.RecoveryKey) {
		return Trust{}, ErrBadTrust
	}
	pub, err := k.public()
	if err != nil {
		return Trust{}, err
	}
	t.Keys = []TrustedKey{{Public: pub}}
	t.Generation = k.Generation
	return t, t.checkRecovery()
}

// DecodeRotation strictly decodes publisher input for SignRotation.
// Clients ignore unknown signed fields after verifying the envelope.
func DecodeRotation(payload []byte) (KeyRotation, error) {
	return decodeRotation(payload, true)
}

func decodeRotation(payload []byte, strict bool) (KeyRotation, error) {
	if err := checkDuplicateKeys(payload); err != nil {
		return KeyRotation{}, fmt.Errorf("%w: %w", ErrMalformedManifest, err)
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	if strict {
		dec.DisallowUnknownFields()
	}
	var k KeyRotation
	if err := dec.Decode(&k); err != nil {
		return KeyRotation{}, fmt.Errorf("%w: %w", ErrMalformedManifest, err)
	}
	if err := atEOF(dec); err != nil {
		return KeyRotation{}, err
	}
	return k, nil
}

// Rotate accepts a cold-signed statement and atomically revokes the old
// release key. Set ResolverConfig.State to a persistent store first.
// Deliver the statement separately from ordinary manifests.
func (r *Resolver) Rotate(ctx context.Context, data []byte) error {
	c := &r.config
	if c.State == nil {
		return ErrBadTrust
	}
	if err := c.Trust.checkRecovery(); err != nil {
		return err
	}
	var env envelope
	if err := checkDuplicateKeys(data); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedManifest, err)
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedManifest, err)
	}
	if len(env.Payload) == 0 {
		return ErrMalformedManifest
	}
	now := r.now()
	cold := Trust{Keys: []TrustedKey{{Public: c.Trust.RecoveryKey}}}
	if _, err := cold.verify(rotationContext, env.Payload, env.Signatures, now); err != nil {
		return err
	}
	k, err := decodeRotation(env.Payload, false)
	if err != nil {
		return err
	}
	pub, err := k.public()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedManifest, err)
	}
	if k.Product != c.Product {
		return ErrWrongProduct
	}
	if k.RecoveryID != KeyID(c.Trust.RecoveryKey) || pub.Equal(c.Trust.RecoveryKey) {
		return ErrBadTrust
	}
	if !now.Before(k.Expires) {
		return ErrExpiredManifest
	}
	return c.State.Update(ctx, func(d *StateData) error {
		current, err := d.EffectiveTrust(c.Product, c.Trust)
		if err != nil {
			return err
		}
		if k.Generation <= max(current.Generation, d.generation()) {
			return ErrStaleManifest
		}
		if pub.Equal(current.Keys[0].Public) {
			return ErrBadTrust
		}
		d.Rotation, d.SerialGeneration, d.Serial, d.Hash = &k, k.Generation, 0, ""
		return nil
	})
}

// Rotate records a recovery statement in the updater's persistent state.
func (u *Updater) Rotate(ctx context.Context, data []byte) error {
	st, err := u.state()
	if err != nil {
		return err
	}
	if st == nil || u.InsecureAcceptStale {
		return ErrBadTrust
	}
	r, err := NewResolver(ResolverConfig{Product: u.Product, Trust: u.Trust, Clock: u.Clock, Sources: u.Sources, State: st})
	if err != nil {
		return err
	}
	return r.Rotate(ctx, data)
}
