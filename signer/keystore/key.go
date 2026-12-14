package keystore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"

	"github.com/btcsuite/btcd/btcec/v2"
	becdsa "github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/sha3"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/bitcoin"
)

// Key is an unlocked keystore entry. Between signatures the secret stays
// sealed under a random per-process session key; it is decrypted into a
// scratch buffer only for the duration of one signature and cleared after.
//
// Go cannot guarantee erasure: the runtime may copy memory and the curve
// libraries keep intermediate values on the stack. Treat Key as reducing,
// not eliminating, plaintext exposure. Key is safe for concurrent use.
type Key struct {
	curve Curve
	pub   []byte

	mu      sync.Mutex
	session []byte // nil after Close
	nonce   []byte
	sealed  []byte
}

// Open decrypts data with passphrase. Wrong passphrases and modified files
// both return ErrDecrypt; unknown versions return ErrVersion before any KDF
// work. The caller should clear passphrase afterwards.
func Open(data, passphrase []byte) (*Key, error) {
	f, err := parse(data)
	if err != nil {
		return nil, err
	}
	kek := deriveKey(passphrase, f.KDF.Salt, f.params())
	defer clear(kek)
	a, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return nil, err
	}
	secret, err := a.Open(make([]byte, 0, secretSize), f.Cipher.Nonce, f.Ciphertext, f.aad())
	if err != nil {
		return nil, ErrDecrypt
	}
	defer clear(secret)
	pub, err := publicKey(f.Curve, secret)
	if err != nil || !bytes.Equal(pub, f.PublicKey) {
		// Only reachable if the file was produced with a matching passphrase
		// by a buggy or malicious writer.
		return nil, fmt.Errorf("%w: public key does not match secret", ErrFormat)
	}
	k := &Key{curve: f.Curve, pub: pub, session: random(chacha20poly1305.KeySize), nonce: random(chacha20poly1305.NonceSizeX)}
	s, err := chacha20poly1305.NewX(k.session)
	if err != nil {
		return nil, err
	}
	k.sealed = s.Seal(nil, k.nonce, secret, nil)
	return k, nil
}

// Curve returns the key type.
func (k *Key) Curve() Curve { return k.curve }

// PublicKey returns the 33-byte compressed secp256k1 key or the 32-byte
// Ed25519 key.
func (k *Key) PublicKey() []byte { return bytes.Clone(k.pub) }

// Close wipes the session key. Later signatures fail with ErrClosed.
func (k *Key) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	clear(k.session)
	clear(k.sealed)
	k.session, k.sealed = nil, nil
}

// use decrypts the secret, passes it to fn and clears it.
func (k *Key) use(fn func(secret []byte) error) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.session == nil {
		return ErrClosed
	}
	s, err := chacha20poly1305.NewX(k.session)
	if err != nil {
		return err
	}
	secret, err := s.Open(make([]byte, 0, secretSize), k.nonce, k.sealed, nil)
	if err != nil {
		return errors.New("keystore: session state corrupted")
	}
	defer clear(secret)
	return fn(secret)
}

func (k *Key) useSecp(fn func(*btcec.PrivateKey) error) error {
	return k.use(func(secret []byte) error {
		priv, err := secpKey(secret)
		if err != nil {
			return err
		}
		defer priv.Zero()
		return fn(priv)
	})
}

type signerFunc[P any] func(ctx context.Context, payload []byte) (P, error)

func (f signerFunc[P]) Sign(ctx context.Context, payload []byte) (P, error) { return f(ctx, payload) }

func (k *Key) check(c Curve) error {
	if k.curve != c {
		return fmt.Errorf("keystore: %s key cannot produce %s signatures", k.curve, c)
	}
	return nil
}

// Ed25519 returns a signer producing 64-byte Ed25519 signatures over the raw
// payload, as chains/solana adapters expect.
func (k *Key) Ed25519() (walletkit.Signer[[]byte], error) {
	if err := k.check(Ed25519); err != nil {
		return nil, err
	}
	return signerFunc[[]byte](func(ctx context.Context, payload []byte) (sig []byte, err error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		err = k.use(func(seed []byte) error {
			priv := ed25519.NewKeyFromSeed(seed)
			defer clear(priv)
			sig = ed25519.Sign(priv, payload)
			return nil
		})
		return sig, err
	}), nil
}

// EVM returns a signer for chains/evm adapters: keccak256(payload) signed as
// r ‖ s ‖ v with low s and v in {0, 1}.
func (k *Key) EVM() (walletkit.Signer[[]byte], error) {
	if err := k.check(Secp256k1); err != nil {
		return nil, err
	}
	return signerFunc[[]byte](func(ctx context.Context, payload []byte) (sig []byte, err error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h := sha3.NewLegacyKeccak256()
		h.Write(payload)
		digest := h.Sum(nil)
		err = k.useSecp(func(priv *btcec.PrivateKey) error {
			c := becdsa.SignCompact(priv, digest, false) // [27+v] ‖ r ‖ s
			sig = append(c[1:], c[0]-27)
			return nil
		})
		return sig, err
	}), nil
}

// Bitcoin returns a signer for chains/bitcoin adapters (ECDSA for P2WPKH,
// BIP86-tweaked Schnorr for P2TR).
func (k *Key) Bitcoin() (walletkit.Signer[bitcoin.Signatures], error) {
	if err := k.check(Secp256k1); err != nil {
		return nil, err
	}
	return signerFunc[bitcoin.Signatures](func(ctx context.Context, payload []byte) (sigs bitcoin.Signatures, err error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		err = k.useSecp(func(priv *btcec.PrivateKey) error {
			sigs, err = bitcoin.NewKeySigner(priv).Sign(ctx, payload)
			return err
		})
		return sigs, err
	}), nil
}
