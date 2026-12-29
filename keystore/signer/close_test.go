package signer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	cap "github.com/lengzhao/WalletKit/cap/signer"
	"github.com/lengzhao/WalletKit/keystore"
	"io"
	"testing"
)

func TestCloseClearsOnlyOwnedKey(t *testing.T) {
	ctx := t.Context()
	store := keystore.NewMemory()
	defer store.Close(ctx)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	defer clear(key)
	if err := store.Create(ctx, "key", key); err != nil {
		t.Fatal(err)
	}
	s, err := New[string](Config{KeyID: "key", Unlocked: true}, Deps{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.PublicKey(ctx); err != nil {
		t.Fatal(err)
	}
	cached := s.key
	if !bytes.Equal(cached, key) {
		t.Fatal("missing cache")
	}
	shutdown, cancel := context.WithCancel(ctx)
	cancel()
	for range 2 {
		if err = s.Close(shutdown); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(cached, make([]byte, len(key))) {
		t.Fatal("key not erased")
	}
	if _, err = s.Sign(ctx, cap.Domain[string]{Chain: "network", Purpose: "account", Version: "1"}, nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	if _, err = s.PublicKey(ctx); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	raw, err := store.Get(ctx, "key")
	defer clear(raw)
	if err != nil || !bytes.Equal(raw, key) {
		t.Fatal("borrowed store was closed or mutated", err)
	}
}
