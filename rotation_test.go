package selfupdate

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBuildGeneration(t *testing.T) {
	ctx := t.Context()
	old, cold, next := newTestKey(t), newTestKey(t), newTestKey(t)
	m := sampleManifest()
	m.Serial = maxSerial
	u := memUpdater(t, t.TempDir(), m, "1.0.0")
	u.Trust = old.trust()
	u.Sources = []Source{memSource{doc: mustSign(t, m, old)}}
	previous := check(t, u)
	m.Generation, m.Serial = 2, 1
	u.Trust = next.trust()
	u.Trust.Generation = 2
	u.Trust.RecoveryKey = cold.pub
	u.Sources = []Source{memSource{doc: mustSign(t, m, next)}}
	_ = check(t, u)
	d, err := u.State.Load(ctx)
	must(t, err)
	if d.SerialGeneration != 2 || d.Serial != 1 || d.Hash == "" {
		t.Fatalf("new generation: %+v", d)
	}
	if err = u.Apply(ctx, previous, Operation{}); !errors.Is(err, ErrStaleManifest) {
		t.Fatalf("old plan: %v", err)
	}
	if err = ImportState(ctx, u.State, []byte(`{"serial":9007199254740991}`)); err != nil {
		t.Fatal(err)
	}
	cfg := ResolverConfig{Product: "app", Trust: u.Trust, State: u.State, Clock: u.Clock, Sources: u.Sources}
	r, err := NewResolver(cfg)
	must(t, err)
	_, err = r.Exact(ctx, "1.2.0", Platform{}, "")
	must(t, err)
	_, err = r.Upgrade(ctx, Query{Current: "1.0.0"}, Platform{})
	must(t, err)
	m.Generation, m.Serial = 0, maxSerial
	u.Trust = old.trust()
	u.Sources = []Source{memSource{doc: mustSign(t, m, old)}}
	if _, err = u.Check(ctx); !errors.Is(err, ErrStaleManifest) {
		t.Fatalf("older build: %v", err)
	}
	m.Generation = 3
	if _, err = OpenManifest(mustSign(t, m, next), cfg.Trust, testNow); !errors.Is(err, ErrNewerGeneration) || errors.Is(err, ErrStaleManifest) {
		t.Fatalf("newer generation: %v", err)
	}
}

func TestBuildReplacesRotation(t *testing.T) {
	old, cold, next, newCold := newTestKey(t), newTestKey(t), newTestKey(t), newTestKey(t)
	for _, tc := range []struct {
		name       string
		backup     ed25519.PublicKey
		generation uint64
	}{
		{"new generation", cold.pub, 3},
		{"new recovery key", newCold.pub, 3},
		{"no recovery key", nil, 3},
		{"equal generation", cold.pub, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			m := sampleManifest()
			m.Generation = tc.generation
			u := memUpdater(t, t.TempDir(), m, "1.0.0")
			u.Trust = next.trust()
			u.Trust.Generation, u.Trust.RecoveryKey = tc.generation, tc.backup
			u.Sources = []Source{memSource{doc: mustSign(t, m, next)}}
			record := KeyRotation{Product: m.Product, Generation: 2, Expires: testNow.Add(-time.Hour), ReleaseKey: FormatPublicKey(old.pub), RecoveryID: KeyID(cold.pub)}
			must(t, u.State.Update(ctx, func(d *StateData) error {
				d.Rotation = &record
				d.SerialGeneration = 2
				if tc.generation > 2 {
					d.Serial = maxSerial
				}
				return nil
			}))
			d, err := u.State.Load(ctx)
			must(t, err)
			effective, err := d.EffectiveTrust(m.Product, u.Trust)
			must(t, err)
			if !effective.Keys[0].Public.Equal(next.pub) {
				t.Fatal("stale rotation took precedence")
			}
			_ = check(t, u)
			d, err = u.State.Load(ctx)
			must(t, err)
			if d.Rotation != nil || d.SerialGeneration != tc.generation || d.Serial != 1 {
				t.Fatalf("not reconciled: %+v", d)
			}
			if tc.backup != nil && newCold.pub.Equal(tc.backup) {
				must(t, u.State.Update(ctx, func(s *StateData) error { s.Rotation = &record; return nil }))
				statement, signErr := SignRotation(KeyRotation{Product: "app", Generation: 4, ReleaseKey: FormatPublicKey(old.pub), Expires: testNow.Add(time.Hour)}, newCold.priv)
				must(t, signErr)
				must(t, u.Rotate(ctx, statement))
			}
		})
	}
}

func TestRotationDecoding(t *testing.T) {
	ctx := t.Context()
	m := sampleManifest()
	u := memUpdater(t, t.TempDir(), m, "1.0.0")
	cold, next := newTestKey(t), newTestKey(t)
	u.Trust.RecoveryKey = cold.pub
	cfg := ResolverConfig{Product: "app", Trust: u.Trust, Clock: u.Clock, Sources: u.Sources}
	r, err := NewResolver(cfg)
	must(t, err)
	k := KeyRotation{Product: "app", Generation: 1, ReleaseKey: FormatPublicKey(next.pub), RecoveryID: KeyID(cold.pub), Expires: testNow.Add(time.Hour)}
	statement, err := SignRotation(k, cold.priv)
	must(t, err)
	if err = r.Rotate(ctx, statement); !errors.Is(err, ErrBadTrust) {
		t.Fatalf("volatile rotation: %v", err)
	}
	signed := func(payload []byte) []byte {
		t.Helper()
		sigs, signErr := sign(rotationContext, payload, []ed25519.PrivateKey{cold.priv})
		must(t, signErr)
		data, marshalErr := json.Marshal(envelope{Payload: payload, Signatures: sigs})
		must(t, marshalErr)
		return data
	}
	for _, data := range [][]byte{[]byte("{"), signed([]byte("{")), signed([]byte(`{"product":"app","Product":"other"}`)), signed([]byte(`{}`))} {
		if err = u.Rotate(ctx, data); !errors.Is(err, ErrMalformedManifest) {
			t.Fatalf("malformed rotation: %v", err)
		}
	}
	payload, err := json.Marshal(k)
	must(t, err)
	payload = append(payload[:len(payload)-1], `,"future":1}`...)
	if _, err = DecodeRotation(payload); !errors.Is(err, ErrMalformedManifest) {
		t.Fatalf("publisher: %v", err)
	}
	must(t, u.Rotate(ctx, signed(payload)))
}

func TestResetCorruptState(t *testing.T) {
	ctx := t.Context()
	m := sampleManifest()
	dir := t.TempDir()
	u := memUpdater(t, dir, m, "1.0.0")
	statePath := filepath.Join(dir, "state.json")
	u.MinSerial = 2
	must(t, os.WriteFile(statePath, []byte("{"), 0o600))
	if _, err := u.Check(ctx); !errors.Is(err, ErrCorruptState) {
		t.Fatalf("corruption: %v", err)
	}
	must(t, u.ResetCorruptState(ctx))
	if _, err := u.Check(ctx); !errors.Is(err, ErrStaleManifest) {
		t.Fatalf("missing floor: %v", err)
	}
	if err := ResetCorruptState(ctx, u.State); !errors.Is(err, ErrInvalid) {
		t.Fatalf("healthy reset: %v", err)
	}
	u.MinSerial = 1
	_ = check(t, u)
}
