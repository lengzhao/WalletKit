// Package keystore stores secp256k1 and Ed25519 keys encrypted at rest with
// Argon2id and XChaCha20-Poly1305, and signs for EVM, Bitcoin and Solana
// adapters without keeping the plaintext key in memory between signatures.
//
// File format (JSON, version 1):
//
//	{"version":1, "curve":"secp256k1"|"ed25519", "public_key":hex,
//	 "kdf":{"name":"argon2id","salt":hex,"time":n,"memory_kib":n,"threads":n},
//	 "cipher":{"name":"xchacha20-poly1305","nonce":hex}, "ciphertext":hex}
//
// Every field except ciphertext is authenticated as associated data, so a
// modified public key, curve or KDF parameter fails decryption just like a
// wrong passphrase.
package keystore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/btcsuite/btcd/btcec/v2"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Curve names the key type stored in a keystore file.
type Curve string

const (
	// Secp256k1 keys sign for EVM and Bitcoin. The secret is a 32-byte scalar.
	Secp256k1 Curve = "secp256k1"
	// Ed25519 keys sign for Solana. The secret is a 32-byte RFC 8032 seed.
	Ed25519 Curve = "ed25519"
)

// Version is the only file format version this package reads and writes.
const Version = 1

var (
	// ErrDecrypt means the passphrase is wrong or the file was modified.
	// The two cases are cryptographically indistinguishable.
	ErrDecrypt = errors.New("keystore: wrong passphrase or modified file")
	// ErrVersion means the file uses an unsupported format version.
	ErrVersion = errors.New("keystore: unsupported version")
	// ErrFormat means the file is malformed or its parameters are out of range.
	ErrFormat = errors.New("keystore: malformed file")
	// ErrClosed means the key was closed and can no longer sign.
	ErrClosed = errors.New("keystore: key closed")
)

// Params are the Argon2id cost parameters used when encrypting.
type Params struct {
	Time      uint32 // iterations
	MemoryKiB uint32
	Threads   uint8
}

// DefaultParams follow RFC 9106's second recommended option (64 MiB, t=3).
var DefaultParams = Params{Time: 3, MemoryKiB: 64 * 1024, Threads: 4}

// Bounds enforced on both encryption and decryption. The upper bounds stop a
// crafted file from forcing excessive memory or CPU use during Open.
const (
	minTime, maxTime           = 1, 20
	minMemoryKiB, maxMemoryKiB = 19 * 1024, 1024 * 1024 // OWASP minimum .. 1 GiB
	minThreads, maxThreads     = 1, 64
	saltSize                   = 16
	secretSize                 = 32
	kdfName                    = "argon2id"
	cipherName                 = "xchacha20-poly1305"
	aadDomain                  = "walletkit/keystore/v1"
)

func (p Params) validate() error {
	if p.Time < minTime || p.Time > maxTime ||
		p.MemoryKiB < minMemoryKiB || p.MemoryKiB > maxMemoryKiB ||
		p.Threads < minThreads || p.Threads > maxThreads {
		return fmt.Errorf("%w: argon2id parameters out of range (time %d..%d, memory %d..%d KiB, threads %d..%d)",
			ErrFormat, minTime, maxTime, minMemoryKiB, maxMemoryKiB, minThreads, maxThreads)
	}
	return nil
}

type file struct {
	Version    int     `json:"version"`
	Curve      Curve   `json:"curve"`
	PublicKey  hexData `json:"public_key"`
	KDF        kdf     `json:"kdf"`
	Cipher     aead    `json:"cipher"`
	Ciphertext hexData `json:"ciphertext"`
}

type kdf struct {
	Name      string  `json:"name"`
	Salt      hexData `json:"salt"`
	Time      uint32  `json:"time"`
	MemoryKiB uint32  `json:"memory_kib"`
	Threads   uint8   `json:"threads"`
}

type aead struct {
	Name  string  `json:"name"`
	Nonce hexData `json:"nonce"`
}

type hexData []byte

func (h hexData) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(h)), nil }

func (h *hexData) UnmarshalText(b []byte) error {
	out := make([]byte, hex.DecodedLen(len(b)))
	if _, err := hex.Decode(out, b); err != nil {
		return err
	}
	*h = out
	return nil
}

// aad encodes every authenticated header field with length prefixes.
func (f *file) aad() []byte {
	var b []byte
	put := func(v []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	put([]byte(aadDomain))
	b = binary.BigEndian.AppendUint32(b, uint32(f.Version))
	put([]byte(f.Curve))
	put(f.PublicKey)
	put([]byte(f.KDF.Name))
	put(f.KDF.Salt)
	b = binary.BigEndian.AppendUint32(b, f.KDF.Time)
	b = binary.BigEndian.AppendUint32(b, f.KDF.MemoryKiB)
	b = append(b, f.KDF.Threads)
	put([]byte(f.Cipher.Name))
	put(f.Cipher.Nonce)
	return b
}

func (f *file) params() Params {
	return Params{Time: f.KDF.Time, MemoryKiB: f.KDF.MemoryKiB, Threads: f.KDF.Threads}
}

// parse decodes and validates a keystore file without running the KDF.
func parse(data []byte) (*file, error) {
	var probe struct {
		Version *int `json:"version"`
	}
	if err := json.Unmarshal(data, &probe); err != nil || probe.Version == nil {
		return nil, fmt.Errorf("%w: missing version", ErrFormat)
	}
	if *probe.Version != Version {
		return nil, fmt.Errorf("%w: %d (want %d)", ErrVersion, *probe.Version, Version)
	}
	var f file
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrFormat)
	}
	if _, err := publicKeySize(f.Curve); err != nil {
		return nil, err
	}
	if n, _ := publicKeySize(f.Curve); len(f.PublicKey) != n {
		return nil, fmt.Errorf("%w: public key length", ErrFormat)
	}
	switch {
	case f.KDF.Name != kdfName:
		return nil, fmt.Errorf("%w: kdf %q", ErrFormat, f.KDF.Name)
	case len(f.KDF.Salt) != saltSize:
		return nil, fmt.Errorf("%w: salt length", ErrFormat)
	case f.Cipher.Name != cipherName:
		return nil, fmt.Errorf("%w: cipher %q", ErrFormat, f.Cipher.Name)
	case len(f.Cipher.Nonce) != chacha20poly1305.NonceSizeX:
		return nil, fmt.Errorf("%w: nonce length", ErrFormat)
	case len(f.Ciphertext) != secretSize+chacha20poly1305.Overhead:
		return nil, fmt.Errorf("%w: ciphertext length", ErrFormat)
	}
	if err := f.params().validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

func publicKeySize(c Curve) (int, error) {
	switch c {
	case Secp256k1:
		return btcec.PubKeyBytesLenCompressed, nil
	case Ed25519:
		return ed25519.PublicKeySize, nil
	}
	return 0, fmt.Errorf("%w: curve %q", ErrFormat, c)
}

// publicKey validates secret for curve and returns its public key: 33-byte
// compressed SEC1 for secp256k1, 32 bytes for Ed25519.
func publicKey(c Curve, secret []byte) ([]byte, error) {
	if len(secret) != secretSize {
		return nil, fmt.Errorf("%w: secret must be %d bytes", ErrFormat, secretSize)
	}
	switch c {
	case Secp256k1:
		priv, err := secpKey(secret)
		if err != nil {
			return nil, err
		}
		defer priv.Zero()
		return priv.PubKey().SerializeCompressed(), nil
	case Ed25519:
		priv := ed25519.NewKeyFromSeed(secret)
		defer clear(priv)
		return bytes.Clone(priv[32:]), nil
	}
	return nil, fmt.Errorf("%w: curve %q", ErrFormat, c)
}

func secpKey(secret []byte) (*btcec.PrivateKey, error) {
	var s btcec.ModNScalar
	if overflow := s.SetByteSlice(secret); overflow || s.IsZero() {
		s.Zero()
		return nil, fmt.Errorf("%w: secp256k1 scalar out of range", ErrFormat)
	}
	return btcec.PrivKeyFromScalar(&s), nil
}

func deriveKey(passphrase []byte, salt []byte, p Params) []byte {
	return argon2.IDKey(passphrase, salt, p.Time, p.MemoryKiB, p.Threads, chacha20poly1305.KeySize)
}

// Encrypt seals secret under passphrase. The caller should clear secret and
// passphrase afterwards; Encrypt keeps no reference to either.
func Encrypt(c Curve, secret, passphrase []byte, p Params) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("keystore: empty passphrase")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	pub, err := publicKey(c, secret)
	if err != nil {
		return nil, err
	}
	f := file{
		Version:   Version,
		Curve:     c,
		PublicKey: pub,
		KDF:       kdf{Name: kdfName, Salt: random(saltSize), Time: p.Time, MemoryKiB: p.MemoryKiB, Threads: p.Threads},
		Cipher:    aead{Name: cipherName, Nonce: random(chacha20poly1305.NonceSizeX)},
	}
	kek := deriveKey(passphrase, f.KDF.Salt, p)
	defer clear(kek)
	a, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return nil, err
	}
	f.Ciphertext = a.Seal(nil, f.Cipher.Nonce, secret, f.aad())
	return json.MarshalIndent(&f, "", "  ")
}

// Generate creates a new random key of curve c and returns the encrypted file.
func Generate(c Curve, passphrase []byte, p Params) ([]byte, error) {
	secret := random(secretSize)
	defer func() { clear(secret) }()
	for c == Secp256k1 { // retry the ~2^-128 chance of an out-of-range scalar
		priv, err := secpKey(secret)
		if err == nil {
			priv.Zero()
			break
		}
		clear(secret)
		secret = random(secretSize)
	}
	return Encrypt(c, secret, passphrase, p)
}

// Inspect returns the curve and public key of a keystore file without
// decrypting it. The values are unauthenticated until Open succeeds.
func Inspect(data []byte) (Curve, []byte, error) {
	f, err := parse(data)
	if err != nil {
		return "", nil, err
	}
	return f.Curve, bytes.Clone(f.PublicKey), nil
}

// Save writes data to a new file readable only by the owner. It refuses to
// overwrite an existing file so a key cannot be lost by accident.
func Save(path string, data []byte) error {
	if _, err := parse(data); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("keystore: crypto/rand failed: " + err.Error())
	}
	return b
}
