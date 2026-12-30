package raw_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	wk "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/signer/raw"
)

type device func(context.Context, []byte) ([]byte, error)

func (d device) Sign(ctx context.Context, p []byte) ([]byte, error) { return d(ctx, p) }

func TestExactFrameAndKeyLifetime(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	signer, err := raw.Local(key)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("chain/frame/v1")
	want := ed25519.Sign(key, msg)
	got, err := signer.Sign(t.Context(), "chain", msg)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("frame changed", err)
	}
	clear(key)
	if _, err := signer.Sign(t.Context(), "chain", msg); err == nil {
		t.Fatal("used cleared key")
	}
}
func TestExternalRawDevice(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, 32))
	var calls int
	d := raw.Key{PublicKey: key.Public().(ed25519.PublicKey), Signer: device(func(ctx context.Context, b []byte) ([]byte, error) {
		calls++
		clear(b)
		return ed25519.Sign(key, b), nil
	})}
	msg := []byte("frame")
	if _, err := d.Sign(t.Context(), "chain", msg); !errors.Is(err, wk.ErrInvalidProof) || string(msg) != "frame" {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.Sign(ctx, "chain", msg); !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal("cancelled device call", err)
	}
	d.Signer = device(nil)
	if _, err := d.Sign(t.Context(), "chain", msg); err == nil {
		t.Fatal("typed nil device")
	}
}
