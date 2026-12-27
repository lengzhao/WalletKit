// Package gochainkit signs GoChainKit account v1 transactions with WalletKit.
//
// It reuses GoChainKit itself rather than re-implementing it: the transaction
// type, canonical encoding, signing domain and transaction ID come from
// GoChainKit's model/account, signatures are produced by GoChainKit's
// keystore signer and verified with the same ed25519/gck-domain-v1 verifier
// the nodes use. This package lives in its own module so the WalletKit core
// never depends on GoChainKit, and GoChainKit never imports WalletKit.
//
// Every shard of a platform is an independent chain (account v1): one key
// holds an independent account on each, and every transaction names its
// executing chain explicitly in Transaction.Shard, which the signature covers
// together with the call, MaxFee and Nonce under that chain's ID:
//
//	Domain{Chain: ShardChainID(shard), Purpose: "account/tx", Version: "1"}
//
// The signing bytes handed to a walletkit.Signer (and, optionally, approved
// with a passkey) are an envelope of that domain and the canonical payload,
// so an authorization is bound to the executing chain as well as to the
// transaction.
package gochainkit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	shardcap "github.com/lengzhao/GoChainKit/cap/shard"
	"github.com/lengzhao/GoChainKit/common/wirecodec"

	walletkit "github.com/lengzhao/WalletKit"

	assetcap "github.com/lengzhao/GoChainKit/cap/asset"
	signcap "github.com/lengzhao/GoChainKit/cap/signer"
	"github.com/lengzhao/GoChainKit/core"
	gcked "github.com/lengzhao/GoChainKit/keystore/ed25519"
	"github.com/lengzhao/GoChainKit/model/account"
	accountwallet "github.com/lengzhao/GoChainKit/wallet/account"
)

// Account is a GoChainKit account: ChainID is PlatformChainID(platform),
// Address the hex account address, Key the Ed25519 public key. The same
// account exists on every shard of the platform.
type Account = walletkit.Account[ed25519.PublicKey]

// ChainPrefix prefixes the WalletKit chain ID of a GoChainKit platform.
const ChainPrefix = "gochainkit:"

// Platform is what a wallet needs to sign for every shard of a platform.
type Platform struct {
	Platform string  `json:"platform"` // hex platform ID
	Shards   []Shard `json:"shards"`
}

// Shard is one chain of the platform.
type Shard struct {
	ID      uint64          `json:"id"`
	Network string          `json:"network"`
	Chain   string          `json:"chain"` // hex ShardChainID: the signing domain
	Fees    account.FeeRule `json:"fees"`  // fee table entry in force
}

// ChainID is the WalletKit chain ID of the platform.
func (p *Platform) ChainID() string { return ChainPrefix + p.Platform }

// Check validates the platform description.
func (p *Platform) Check() error {
	if p == nil || p.Platform == "" || len(p.Shards) == 0 {
		return errors.New("gochainkit: empty platform")
	}
	for i, s := range p.Shards {
		if s.ID == 0 || i > 0 && s.ID <= p.Shards[i-1].ID || s.Network == "" {
			return fmt.Errorf("gochainkit: shard %d incomplete", i)
		}
		if c, err := hex.DecodeString(s.Chain); err != nil || len(c) == 0 {
			return fmt.Errorf("gochainkit: shard %d chain ID missing", i)
		}
	}
	return nil
}

func (p *Platform) shard(v *uint64, field string) (uint64, error) {
	if v == nil {
		return 0, fmt.Errorf("gochainkit: %s required: every transaction names its chain explicitly", field)
	}
	if _, err := p.entry(*v); err == nil {
		return *v, nil
	}
	return 0, fmt.Errorf("gochainkit: %s %d not in platform", field, *v)
}
func (p *Platform) entry(id uint64) (Shard, error) {
	if p == nil || id == 0 {
		return Shard{}, errors.New("invalid platform or zero shard")
	}
	for _, x := range p.Shards {
		if x.ID == id {
			return x, nil
		}
	}
	return Shard{}, fmt.Errorf("shard %d not in platform", id)
}
func (p *Platform) Chain(s uint64) (core.ID, error) {
	x, err := p.entry(s)
	if err != nil {
		return "", err
	}
	c, err := hex.DecodeString(x.Chain)
	if err != nil || len(c) == 0 {
		return "", fmt.Errorf("gochainkit: shard %d chain ID missing", s)
	}
	return core.ID(c), nil
}

// Quote is the minimum Fee of t on its executing chain: the chain's transfer
// or cross-shard minimum, or GasLimit × gas price for contracts. Only the
// executing chain charges.
func (p *Platform) Quote(t Tx) (uint64, error) {
	if t.Shard == nil {
		return 0, errors.New("Shard required")
	}
	x, err := p.entry(*t.Shard)
	if err != nil {
		return 0, err
	}
	f := x.Fees
	v, err := t.Transaction()
	if err != nil {
		return 0, err
	}
	cost, err := account.MinimumFee(v, f, account.DefaultGasSchedule.GasPrice)
	if err != nil {
		return 0, err
	}
	n, ok := cost.Uint64()
	if !ok {
		return 0, errors.New("fee exceeds uint64")
	}
	return n, nil

}

// NewAccount returns the platform account of an account public key.
func (p *Platform) NewAccount(key ed25519.PublicKey) (Account, error) {
	if len(key) != ed25519.PublicKeySize {
		return Account{}, errors.New("gochainkit: account keys are 32-byte Ed25519 keys")
	}
	return Account{ChainID: p.ChainID(), Address: Address(key), Key: bytes.Clone(key)}, nil
}

// Address is the hex account address of key (sha256 of the key), the same on
// every shard.
func Address(key ed25519.PublicKey) string {
	a := account.Transaction{PublicKey: key}.Sender()
	return hex.EncodeToString(a[:])
}

// ParseAddress decodes a hex account address.
func ParseAddress(s string) (assetcap.Address, error) {
	var a assetcap.Address
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(a) {
		return a, fmt.Errorf("gochainkit: address must be %d hex bytes", len(a))
	}
	copy(a[:], b)
	return a, nil
}

// Adapter implements walletkit.Adapter for account v1 transactions on p.
type Adapter struct{ P *Platform }

var _ walletkit.Adapter[Tx, ed25519.PublicKey, []byte] = Adapter{}

// prepare checks t for a and returns its domain and canonical payload: the
// exact bytes GoChainKit signs and nodes verify.
func (ad Adapter) prepare(a Account, t Tx) (signcap.Domain, []byte, error) {
	p := ad.P
	if err := p.Check(); err != nil {
		return signcap.Domain{}, nil, err
	}
	if a.ChainID != p.ChainID() {
		return signcap.Domain{}, nil, fmt.Errorf("gochainkit: account chain %q is not platform %q", a.ChainID, p.ChainID())
	}
	if len(a.Key) != ed25519.PublicKeySize || a.Address != Address(a.Key) {
		return signcap.Domain{}, nil, errors.New("gochainkit: account address does not match its key")
	}
	if t.PublicKey != nil && !bytes.Equal(t.PublicKey, a.Key) {
		return signcap.Domain{}, nil, errors.New("gochainkit: transaction key is not the account key")
	}
	shard, err := p.shard(t.Shard, "Shard")
	if err != nil {
		return signcap.Domain{}, nil, err
	}
	if t.DstShard != nil {
		if _, err := p.shard(t.DstShard, "DstShard"); err != nil {
			return signcap.Domain{}, nil, err
		}
	}
	if t.DstShard != nil && *t.DstShard != shard && !shardcap.Adjacent(shard, *t.DstShard) {
		return signcap.Domain{}, nil, errors.New("destination must be adjacent")
	}
	quote, err := p.Quote(t)
	if err != nil {
		return signcap.Domain{}, nil, err
	}
	if t.Fee < quote {
		return signcap.Domain{}, nil, fmt.Errorf("gochainkit: fee %d below shard %d minimum %d", t.Fee, shard, quote)
	}
	chain, err := p.Chain(shard)
	if err != nil {
		return signcap.Domain{}, nil, err
	}
	t.PublicKey = a.Key
	payload, err := t.SigningPayload()
	if err != nil {
		return signcap.Domain{}, nil, fmt.Errorf("gochainkit: %w", err)
	}
	if payload == nil {
		return signcap.Domain{}, nil, errors.New("gochainkit: claims are unsigned")
	}
	return account.Domain(chain), payload, nil
}

// SigningBytes returns the envelope of the executing chain's domain and the
// canonical payload. A passkey approving these bytes approves the chain, the
// shards, the fee and the nonce.
func (ad Adapter) SigningBytes(a Account, t Tx) ([]byte, error) {
	if !t.payment() {
		return nil, fmt.Errorf("%w: use SignContract", walletkit.ErrUnauthorized)
	}
	d, payload, err := ad.prepare(a, t)
	if err != nil {
		return nil, err
	}
	return Envelope(d, payload), nil
}

// Verify checks sig the way a node does: ed25519/gck-domain-v1 under the
// executing chain's domain.
func (ad Adapter) Verify(a Account, t Tx, sig []byte) error {
	d, payload, err := ad.prepare(a, t)
	if err != nil {
		return err
	}
	return gcked.Verifier{}.Verify(context.Background(), signcap.PublicKey{Algorithm: account.KeyAlgorithm, Bytes: a.Key}, d, payload, sig)
}

const envelopePrefix = "walletkit/gochainkit/sign/v1\x00"

// Envelope is the signing bytes of payload under domain d: a fixed prefix
// and the chain, purpose, version and payload with uint64 length prefixes.
func Envelope(d signcap.Domain, payload []byte) []byte {
	b := []byte(envelopePrefix)
	for _, f := range [][]byte{[]byte(d.Chain), []byte(d.Purpose), []byte(d.Version), payload} {
		b = binary.BigEndian.AppendUint64(b, uint64(len(f)))
		b = append(b, f...)
	}
	return b
}

func decodeEnvelope(b []byte) (signcap.Domain, []byte, error) {
	rest, ok := bytes.CutPrefix(b, []byte(envelopePrefix))
	if !ok {
		return signcap.Domain{}, nil, errors.New("gochainkit: not a signing envelope")
	}
	var f [4][]byte
	for i := range f {
		if len(rest) < 8 {
			return signcap.Domain{}, nil, errors.New("gochainkit: truncated signing envelope")
		}
		n := binary.BigEndian.Uint64(rest)
		rest = rest[8:]
		if n > uint64(len(rest)) {
			return signcap.Domain{}, nil, errors.New("gochainkit: truncated signing envelope")
		}
		f[i], rest = rest[:n], rest[n:]
	}
	if len(rest) != 0 {
		return signcap.Domain{}, nil, errors.New("gochainkit: trailing bytes in signing envelope")
	}
	return signcap.Domain{Chain: core.ID(f[0]), Purpose: string(f[1]), Version: string(f[2])}, f[3], nil
}

// KeystoreSigner adapts a GoChainKit signer (keystore/signer over an
// encrypted keystore, or any signcap.Signer) to walletkit.Signer. It signs
// only account v1 transaction envelopes produced by Adapter; the private key
// stays inside the GoChainKit signer.
type KeystoreSigner struct{ S signcap.Signer }

func (k KeystoreSigner) Sign(ctx context.Context, envelope []byte) ([]byte, error) {
	if k.S == nil {
		return nil, errors.New("gochainkit: nil signer")
	}
	d, payload, err := decodeEnvelope(envelope)
	if err != nil {
		return nil, err
	}
	want := account.Domain(d.Chain)
	if d.Chain == "" || d.Purpose != want.Purpose || d.Version != want.Version {
		return nil, fmt.Errorf("gochainkit: refusing to sign domain %s/%s", d.Purpose, d.Version)
	}
	return k.S.Sign(ctx, d, payload)
}

// KeystoreAccount returns the platform account of a GoChainKit signer.
func (p *Platform) KeystoreAccount(ctx context.Context, s signcap.Signer) (Account, error) {
	pub, err := s.PublicKey(ctx)
	if err != nil {
		return Account{}, err
	}
	if pub.Algorithm != account.KeyAlgorithm {
		return Account{}, fmt.Errorf("gochainkit: account keys use %s, not %s", account.KeyAlgorithm, pub.Algorithm)
	}
	return p.NewAccount(pub.Bytes)
}

// Signed is a signed transaction ready for submission: Data is the canonical
// CBOR (base64) that nodes decode, ID the hex chain-bound transaction ID.
type Signed struct {
	ID       string  `json:"id"`
	Shard    uint64  `json:"shard"`
	DstShard *uint64 `json:"dstShard,omitempty"`
	Nonce    uint64  `json:"nonce"`
	Fee      uint64  `json:"fee"`
	Amount   uint64  `json:"amount,omitempty"`
	Data     string  `json:"data"`
}

// Seal attaches sig to t after verifying it and derives the transaction ID
// with GoChainKit's account.Wrap for the executing chain.
func (ad Adapter) Seal(a Account, t Tx, sig []byte) (Signed, error) {
	if err := ad.Verify(a, t, sig); err != nil {
		return Signed{}, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err)
	}
	chain, _ := ad.P.Chain(*t.Shard)
	t.PublicKey, t.Signature = bytes.Clone(a.Key), bytes.Clone(sig)
	v, err := t.Transaction()
	if err != nil {
		return Signed{}, err
	}
	w, err := account.Wrap(v, chain)
	if err != nil {
		return Signed{}, err
	}
	data, err := wirecodec.Marshal(v)
	if err != nil {
		return Signed{}, err
	}
	return Signed{ID: hex.EncodeToString([]byte(w.ID())), Shard: *t.Shard, DstShard: t.DstShard, Nonce: t.Nonce, Fee: t.Fee, Amount: t.Amount,
		Data: base64.StdEncoding.EncodeToString(data)}, nil
}

// Sign signs t with signer through walletkit.Sign (prepare, sign, verify
// locally) and seals it. Wrap signer with passkey.Guard to require a passkey
// approval of these exact signing bytes.
func Sign(ctx context.Context, p *Platform, a Account, t Tx, signer walletkit.Signer[[]byte]) (Signed, error) {
	ad := Adapter{P: p}
	sig, err := walletkit.Sign(ctx, ad, a, t, signer)
	if err != nil {
		return Signed{}, err
	}
	return ad.Seal(a, t, sig)
}

// Decode returns the transaction of a signed submission.
func (s Signed) Decode() (Tx, error) {
	// A wire-only submission (e.g. a node receiving POST /transactions)
	// has no external routing assertion. Decode its shard from the bytes.
	if s.Shard == 0 {
		raw, err := base64.StdEncoding.DecodeString(s.Data)
		if err != nil {
			return Tx{}, err
		}
		var v account.Transaction
		if err := wirecodec.Unmarshal(raw, &v); err != nil {
			return Tx{}, err
		}
		if v.Shard == nil || *v.Shard == 0 {
			return Tx{}, errors.New("signed transaction: shard required")
		}
		return fromWire(v)
	}
	t, err := accountwallet.DecodeSigned(s.submission())
	if err != nil {
		return Tx{}, err
	}
	return fromWire(t)
}
