// Package bitcoin signs and verifies PSBTs that spend single-key P2WPKH
// (BIP143) and P2TR key-path (BIP341/BIP86) outputs.
//
// The transaction type is a *psbt.Packet whose inputs all spend outputs of the
// account and carry a witness UTXO; P2WPKH inputs must also carry the previous
// transaction, because BIP143 sighashes commit only to each input's own amount
// and a forged witness UTXO could otherwise hide the fee. The signing payload
// commits to the chain, the account and every input's sighash; the sighashes
// commit to all outputs, the spent amounts, the version and the lock time.
// Changing any of them changes the payload, so a [passkey.Guard] approval
// covers the whole transaction.
//
// Local keys sign through [KeySigner]. External wallets such as UniSat sign in
// the browser: pass the returned PSBT to [SignaturesFromPSBT], then let
// [Adapter.Verify] or [Finalize] check every signature against the account key.
package bitcoin

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	walletkit "github.com/lengzhao/WalletKit"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// CAIP-2 chain IDs (bip122 namespace: first 32 hex chars of the genesis hash).
var (
	Mainnet = chainID(&chaincfg.MainNetParams)
	Testnet = chainID(&chaincfg.TestNet3Params)
	Signet  = chainID(&chaincfg.SigNetParams)
	Regtest = chainID(&chaincfg.RegressionNetParams)
)

// DustLimit is the smallest output value BuildTransfer creates. It is above
// the relay dust threshold of every standard output type.
const DustLimit = 546

const payloadDomain = "walletkit/bitcoin/psbt/v1"

// Input kinds in the signing payload.
const (
	kindP2WPKH byte = 1
	kindP2TR   byte = 2
)

// Account binds an address to its secp256k1 public key. For P2TR the key is
// the BIP86 internal key (what UniSat getPublicKey returns), not the output key.
type Account = walletkit.Account[*btcec.PublicKey]

// Signatures holds one witness signature per input, in input order: DER ECDSA
// plus SIGHASH_ALL for P2WPKH, 64-byte BIP340 Schnorr (SIGHASH_DEFAULT) for P2TR.
type Signatures [][]byte

// Adapter implements walletkit.Adapter for one Bitcoin network.
type Adapter struct{ ChainID string }

var _ walletkit.Adapter[*psbt.Packet, *btcec.PublicKey, Signatures] = Adapter{}

// NewAccount derives the account address of the given type ("p2wpkh" or "p2tr").
func NewAccount(chainID, addrType string, key *btcec.PublicKey) (Account, error) {
	params, err := Params(chainID)
	if err != nil {
		return Account{}, err
	}
	if key == nil {
		return Account{}, errors.New("bitcoin: missing public key")
	}
	var addr btcutil.Address
	switch addrType {
	case "p2wpkh":
		addr, err = btcutil.NewAddressWitnessPubKeyHash(btcutil.Hash160(key.SerializeCompressed()), params)
	case "p2tr":
		addr, err = btcutil.NewAddressTaproot(schnorr.SerializePubKey(txscript.ComputeTaprootKeyNoScript(key)), params)
	default:
		return Account{}, fmt.Errorf("bitcoin: unsupported address type %q", addrType)
	}
	if err != nil {
		return Account{}, err
	}
	return Account{ChainID: chainID, Address: addr.EncodeAddress(), Key: key}, nil
}

// Params returns the network parameters for a CAIP-2 chain ID.
func Params(id string) (*chaincfg.Params, error) {
	for _, p := range []*chaincfg.Params{&chaincfg.MainNetParams, &chaincfg.TestNet3Params, &chaincfg.SigNetParams, &chaincfg.RegressionNetParams} {
		if id == chainID(p) {
			return p, nil
		}
	}
	return nil, fmt.Errorf("bitcoin: unsupported chain %q", id)
}

func chainID(p *chaincfg.Params) string { return "bip122:" + p.GenesisHash.String()[:32] }

// DecodeAddress parses addr and rejects addresses of other networks.
// Testnet and signet share the "tb" prefix and cannot be told apart.
func DecodeAddress(chainID, addr string) (btcutil.Address, error) {
	params, err := Params(chainID)
	if err != nil {
		return nil, err
	}
	a, err := btcutil.DecodeAddress(addr, params)
	if err != nil {
		return nil, fmt.Errorf("bitcoin: invalid address %q: %w", addr, err)
	}
	if !a.IsForNet(params) || a.EncodeAddress() != addr {
		return nil, fmt.Errorf("bitcoin: address %q is not for %s", addr, params.Name)
	}
	return a, nil
}

type owner struct {
	kind     byte
	pkScript []byte
	output   *btcec.PublicKey // key the signature verifies against
}

// checkAccount verifies that the address is derived from the key.
func checkAccount(chain string, a Account) (owner, error) {
	if chain == "" || a.ChainID != chain {
		return owner{}, fmt.Errorf("bitcoin: account chain %q, adapter chain %q", a.ChainID, chain)
	}
	if a.Key == nil {
		return owner{}, errors.New("bitcoin: account has no public key")
	}
	addr, err := DecodeAddress(a.ChainID, a.Address)
	if err != nil {
		return owner{}, err
	}
	var o owner
	var want Account
	switch addr.(type) {
	case *btcutil.AddressWitnessPubKeyHash:
		o = owner{kind: kindP2WPKH, output: a.Key}
		want, err = NewAccount(a.ChainID, "p2wpkh", a.Key)
	case *btcutil.AddressTaproot:
		o = owner{kind: kindP2TR, output: txscript.ComputeTaprootKeyNoScript(a.Key)}
		want, err = NewAccount(a.ChainID, "p2tr", a.Key)
	default:
		return owner{}, fmt.Errorf("bitcoin: address %s is neither P2WPKH nor P2TR", a.Address)
	}
	if err != nil {
		return owner{}, err
	}
	if want.Address != a.Address {
		return owner{}, fmt.Errorf("bitcoin: address %s does not belong to the account key", a.Address)
	}
	if o.pkScript, err = txscript.PayToAddrScript(addr); err != nil {
		return owner{}, err
	}
	return o, nil
}

// sighashes validates the packet and returns one sighash per input.
func sighashes(o owner, p *psbt.Packet) ([][32]byte, error) {
	if p == nil || p.UnsignedTx == nil {
		return nil, errors.New("bitcoin: missing PSBT")
	}
	tx := p.UnsignedTx
	if len(tx.TxIn) == 0 || len(tx.TxOut) == 0 || len(p.Inputs) != len(tx.TxIn) || len(p.Outputs) != len(tx.TxOut) {
		return nil, errors.New("bitcoin: PSBT needs inputs and outputs")
	}
	if err := p.SanityCheck(); err != nil {
		return nil, fmt.Errorf("bitcoin: %w", err)
	}
	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	seen := map[wire.OutPoint]bool{}
	var in int64
	for i, pin := range p.Inputs {
		if prev := tx.TxIn[i].PreviousOutPoint; seen[prev] {
			return nil, fmt.Errorf("bitcoin: input %d spends %v twice", i, prev)
		} else {
			seen[prev] = true
		}
		u := pin.WitnessUtxo
		if u == nil {
			return nil, fmt.Errorf("bitcoin: input %d has no witness UTXO", i)
		}
		if !bytes.Equal(u.PkScript, o.pkScript) {
			return nil, fmt.Errorf("bitcoin: input %d is not owned by the account", i)
		}
		if u.Value <= 0 || u.Value > btcutil.MaxSatoshi {
			return nil, fmt.Errorf("bitcoin: input %d has invalid amount %d", i, u.Value)
		}
		// BIP143 sighashes commit only to the input's own amount, so a
		// P2WPKH witness UTXO alone can lie about the fee across two
		// approvals. Require the previous transaction to prove the amount.
		// BIP341 sighashes commit to every amount, so P2TR does not need it.
		nw := pin.NonWitnessUtxo
		if nw == nil && o.kind == kindP2WPKH {
			return nil, fmt.Errorf("bitcoin: P2WPKH input %d has no previous transaction", i)
		}
		if nw != nil {
			prev := tx.TxIn[i].PreviousOutPoint
			if nw.TxHash() != prev.Hash || int(prev.Index) >= len(nw.TxOut) ||
				nw.TxOut[prev.Index].Value != u.Value || !bytes.Equal(nw.TxOut[prev.Index].PkScript, u.PkScript) {
				return nil, fmt.Errorf("bitcoin: input %d witness UTXO contradicts the previous transaction", i)
			}
		}
		want := txscript.SigHashAll
		if o.kind == kindP2TR {
			want = txscript.SigHashDefault
		}
		if pin.SighashType != 0 && pin.SighashType != want {
			return nil, fmt.Errorf("bitcoin: input %d requests sighash type %#x", i, uint32(pin.SighashType))
		}
		fetcher.AddPrevOut(tx.TxIn[i].PreviousOutPoint, u)
		if in += u.Value; in > btcutil.MaxSatoshi {
			return nil, errors.New("bitcoin: input total exceeds the money supply")
		}
	}
	var out int64
	for i, txOut := range tx.TxOut {
		if txOut.Value < 0 || txOut.Value > btcutil.MaxSatoshi {
			return nil, fmt.Errorf("bitcoin: output %d has invalid amount", i)
		}
		if out += txOut.Value; out > btcutil.MaxSatoshi {
			return nil, errors.New("bitcoin: output total exceeds the money supply")
		}
	}
	if out > in {
		return nil, fmt.Errorf("bitcoin: outputs %d exceed inputs %d", out, in)
	}
	cache := txscript.NewTxSigHashes(tx, fetcher)
	hashes := make([][32]byte, len(tx.TxIn))
	for i := range tx.TxIn {
		ht := txscript.SigHashAll
		if o.kind == kindP2TR {
			ht = txscript.SigHashDefault
		}
		h, err := sigHash(o.kind, ht, tx, i, fetcher, cache)
		if err != nil {
			return nil, fmt.Errorf("bitcoin: sighash for input %d: %w", i, err)
		}
		hashes[i] = h
	}
	return hashes, nil
}

// sigHash computes the BIP143 (P2WPKH) or BIP341 key-path (P2TR) digest.
func sigHash(kind byte, ht txscript.SigHashType, tx *wire.MsgTx, i int, fetcher txscript.PrevOutputFetcher, cache *txscript.TxSigHashes) ([32]byte, error) {
	var out [32]byte
	var h []byte
	var err error
	if kind == kindP2TR {
		h, err = txscript.CalcTaprootSignatureHash(cache, ht, tx, i, fetcher)
	} else {
		prev := fetcher.FetchPrevOutput(tx.TxIn[i].PreviousOutPoint)
		if prev == nil {
			return out, errors.New("unknown previous output")
		}
		h, err = txscript.CalcWitnessSigHash(prev.PkScript, cache, ht, tx, i, prev.Value)
	}
	copy(out[:], h)
	return out, err
}

// SigningBytes returns the domain, chain, address and one (kind, sighash) pair
// per input. It rejects foreign inputs, other networks and non-default sighash types.
func (ad Adapter) SigningBytes(a Account, p *psbt.Packet) ([]byte, error) {
	o, err := checkAccount(ad.ChainID, a)
	if err != nil {
		return nil, err
	}
	hashes, err := sighashes(o, p)
	if err != nil {
		return nil, err
	}
	b := []byte(payloadDomain)
	for _, s := range []string{a.ChainID, a.Address} {
		b = append(b, byte(len(s)))
		b = append(b, s...)
	}
	b = binary.BigEndian.AppendUint32(b, uint32(len(hashes)))
	for _, h := range hashes {
		b = append(b, o.kind)
		b = append(b, h[:]...)
	}
	return b, nil
}

type digest struct {
	kind byte
	hash [32]byte
}

func parsePayload(b []byte) ([]digest, error) {
	bad := errors.New("bitcoin: malformed signing payload")
	if !bytes.HasPrefix(b, []byte(payloadDomain)) {
		return nil, bad
	}
	b = b[len(payloadDomain):]
	for range 2 {
		if len(b) < 1 || len(b) < 1+int(b[0]) {
			return nil, bad
		}
		b = b[1+int(b[0]):]
	}
	if len(b) < 4 {
		return nil, bad
	}
	n := binary.BigEndian.Uint32(b)
	b = b[4:]
	if n == 0 || uint64(len(b)) != uint64(n)*33 {
		return nil, bad
	}
	ds := make([]digest, n)
	for i := range ds {
		ds[i].kind = b[0]
		if ds[i].kind != kindP2WPKH && ds[i].kind != kindP2TR {
			return nil, bad
		}
		copy(ds[i].hash[:], b[1:33])
		b = b[33:]
	}
	return ds, nil
}

// Verify rebuilds every sighash and checks one signature per input against the
// account key (the BIP86-tweaked output key for P2TR). Signatures must be
// canonical: strict low-S DER with SIGHASH_ALL, or 64-byte Schnorr.
func (ad Adapter) Verify(a Account, p *psbt.Packet, sigs Signatures) error {
	o, err := checkAccount(ad.ChainID, a)
	if err != nil {
		return err
	}
	hashes, err := sighashes(o, p)
	if err != nil {
		return err
	}
	if len(sigs) != len(hashes) {
		return fmt.Errorf("bitcoin: %d signatures for %d inputs", len(sigs), len(hashes))
	}
	for i, h := range hashes {
		if err := verifySig(o, h, sigs[i]); err != nil {
			return fmt.Errorf("bitcoin: input %d: %w", i, err)
		}
	}
	return nil
}

func verifySig(o owner, h [32]byte, sig []byte) error {
	if o.kind == kindP2TR {
		if len(sig) != schnorr.SignatureSize {
			return errors.New("taproot signature must be 64 bytes (SIGHASH_DEFAULT)")
		}
		s, err := schnorr.ParseSignature(sig)
		if err != nil || !s.Verify(h[:], o.output) {
			return errors.New("invalid Schnorr signature")
		}
		return nil
	}
	if len(sig) < 2 || sig[len(sig)-1] != byte(txscript.SigHashAll) {
		return errors.New("signature must end with SIGHASH_ALL")
	}
	der := sig[:len(sig)-1]
	s, err := ecdsa.ParseDERSignature(der)
	if err != nil || !bytes.Equal(s.Serialize(), der) {
		return errors.New("signature is not canonical low-S DER")
	}
	if !s.Verify(h[:], o.output) {
		return errors.New("invalid ECDSA signature")
	}
	return nil
}

// KeySigner signs payloads from Adapter.SigningBytes with an in-memory key.
// Wrap it in passkey.Guard to require user approval per transaction.
type KeySigner struct{ key *btcec.PrivateKey }

func NewKeySigner(key *btcec.PrivateKey) *KeySigner { return &KeySigner{key} }

func (s *KeySigner) Sign(ctx context.Context, payload []byte) (Signatures, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || s.key == nil {
		return nil, errors.New("bitcoin: uninitialized signer")
	}
	ds, err := parsePayload(payload)
	if err != nil {
		return nil, err
	}
	sigs := make(Signatures, len(ds))
	for i, d := range ds {
		if d.kind == kindP2TR {
			sig, err := schnorr.Sign(txscript.TweakTaprootPrivKey(*s.key, nil), d.hash[:])
			if err != nil {
				return nil, err
			}
			sigs[i] = sig.Serialize()
		} else {
			sigs[i] = append(ecdsa.Sign(s.key, d.hash[:]).Serialize(), byte(txscript.SigHashAll))
		}
	}
	return sigs, nil
}

// SignaturesFromPSBT extracts the account's signatures from a PSBT signed by
// an external wallet, accepting partial signatures or finalized witnesses. The
// signed PSBT must describe the same transaction as unsigned; verification
// still uses the amounts from unsigned, so call Adapter.Verify or Finalize next.
func SignaturesFromPSBT(a Account, unsigned, signed *psbt.Packet) (Signatures, error) {
	if unsigned == nil || signed == nil || unsigned.UnsignedTx == nil || signed.UnsignedTx == nil {
		return nil, errors.New("bitcoin: missing PSBT")
	}
	if a.Key == nil {
		return nil, errors.New("bitcoin: account has no public key")
	}
	if unsigned.UnsignedTx.TxHash() != signed.UnsignedTx.TxHash() || len(signed.Inputs) != len(unsigned.UnsignedTx.TxIn) {
		return nil, errors.New("bitcoin: wallet returned a different transaction")
	}
	pub := a.Key.SerializeCompressed()
	sigs := make(Signatures, len(signed.Inputs))
	for i, in := range signed.Inputs {
		switch {
		case len(in.FinalScriptWitness) > 0:
			w, err := parseWitness(in.FinalScriptWitness)
			if err != nil {
				return nil, fmt.Errorf("bitcoin: input %d: %w", i, err)
			}
			switch {
			case len(w) == 1:
				sigs[i] = w[0]
			case len(w) == 2 && bytes.Equal(w[1], pub):
				sigs[i] = w[0]
			default:
				return nil, fmt.Errorf("bitcoin: input %d witness is not a single-key spend by the account", i)
			}
		case len(in.TaprootKeySpendSig) > 0:
			sigs[i] = in.TaprootKeySpendSig
		default:
			for _, ps := range in.PartialSigs {
				if bytes.Equal(ps.PubKey, pub) {
					sigs[i] = ps.Signature
				}
			}
		}
		if sigs[i] == nil {
			return nil, fmt.Errorf("bitcoin: input %d is not signed", i)
		}
	}
	return sigs, nil
}

func parseWitness(b []byte) (wire.TxWitness, error) {
	r := bytes.NewReader(b)
	n, err := wire.ReadVarInt(r, 0)
	if err != nil || n > 16 {
		return nil, errors.New("malformed witness")
	}
	w := make(wire.TxWitness, n)
	for i := range w {
		if w[i], err = wire.ReadVarBytes(r, 0, txscript.MaxScriptSize, "witness item"); err != nil {
			return nil, errors.New("malformed witness")
		}
	}
	if r.Len() != 0 {
		return nil, errors.New("trailing witness bytes")
	}
	return w, nil
}

// Finalize verifies sigs and returns the signed transaction ready to broadcast.
func Finalize(ad Adapter, a Account, p *psbt.Packet, sigs Signatures) (*wire.MsgTx, error) {
	if err := ad.Verify(a, p, sigs); err != nil {
		return nil, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err)
	}
	o, err := checkAccount(ad.ChainID, a)
	if err != nil {
		return nil, err
	}
	tx := p.UnsignedTx.Copy()
	pub := a.Key.SerializeCompressed()
	for i, in := range tx.TxIn {
		if o.kind == kindP2TR {
			in.Witness = wire.TxWitness{sigs[i]}
		} else {
			in.Witness = wire.TxWitness{sigs[i], pub}
		}
	}
	return tx, nil
}

// UTXO is an unspent output of the account.
type UTXO struct {
	TxID      string `json:"txid"`
	Vout      uint32 `json:"vout"`
	Value     int64  `json:"value"`
	Confirmed bool   `json:"confirmed"`
	// PrevTx is the transaction that created the output. BuildTransfer
	// requires it for P2WPKH accounts (see Client.Transaction).
	PrevTx *wire.MsgTx `json:"-"`
}

// Transfer describes a payment from the account.
type Transfer struct {
	To      string
	Amount  int64 // satoshis
	FeeRate int64 // sat/vB
}

// BuildTransfer selects UTXOs (largest first), pays Amount to To and returns
// change above DustLimit to the account. Inputs signal RBF (BIP125).
func BuildTransfer(a Account, utxos []UTXO, t Transfer) (*psbt.Packet, error) {
	o, err := checkAccount(a.ChainID, a)
	if err != nil {
		return nil, err
	}
	to, err := DecodeAddress(a.ChainID, t.To)
	if err != nil {
		return nil, err
	}
	toScript, err := txscript.PayToAddrScript(to)
	if err != nil {
		return nil, err
	}
	if t.Amount < DustLimit || t.Amount > btcutil.MaxSatoshi {
		return nil, fmt.Errorf("bitcoin: amount %d below dust limit %d or too large", t.Amount, DustLimit)
	}
	if t.FeeRate < 1 || t.FeeRate > 10_000 {
		return nil, fmt.Errorf("bitcoin: fee rate %d sat/vB out of range", t.FeeRate)
	}
	inSize := int64(68)
	if o.kind == kindP2TR {
		inSize = 58
	}
	outSize := func(script []byte) int64 { return 9 + int64(len(script)) }
	// vbytes = 11 overhead (incl. segwit marker) + inputs + outputs, rounded up.
	baseFee := (11 + outSize(toScript)) * t.FeeRate
	changeFee := outSize(o.pkScript) * t.FeeRate

	sorted := append([]UTXO(nil), utxos...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Value > sorted[j].Value })
	tx := wire.NewMsgTx(2)
	var used []UTXO
	var in int64
	fee := baseFee
	for _, u := range sorted {
		if in >= t.Amount+fee {
			break
		}
		h, err := chainhash.NewHashFromStr(u.TxID)
		if err != nil || len(u.TxID) != 2*chainhash.HashSize || u.Value <= 0 || u.Value > btcutil.MaxSatoshi || in > math.MaxInt64-u.Value {
			return nil, fmt.Errorf("bitcoin: invalid UTXO %s:%d", u.TxID, u.Vout)
		}
		if o.kind == kindP2WPKH && u.PrevTx == nil {
			return nil, fmt.Errorf("bitcoin: UTXO %s:%d needs its previous transaction", u.TxID, u.Vout)
		}
		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Hash: *h, Index: u.Vout}, Sequence: wire.MaxTxInSequenceNum - 2})
		used = append(used, u)
		in += u.Value
		fee += inSize * t.FeeRate
	}
	if in < t.Amount+fee {
		return nil, fmt.Errorf("bitcoin: insufficient funds: have %d, need %d", in, t.Amount+fee)
	}
	tx.AddTxOut(wire.NewTxOut(t.Amount, toScript))
	if change := in - t.Amount - fee - changeFee; change >= DustLimit {
		tx.AddTxOut(wire.NewTxOut(change, o.pkScript))
	}
	p, err := psbt.NewFromUnsignedTx(tx)
	if err != nil {
		return nil, err
	}
	for i := range tx.TxIn {
		p.Inputs[i].WitnessUtxo = wire.NewTxOut(used[i].Value, o.pkScript)
		if o.kind == kindP2WPKH {
			p.Inputs[i].NonWitnessUtxo = used[i].PrevTx
		}
		if o.kind == kindP2TR {
			p.Inputs[i].TaprootInternalKey = schnorr.SerializePubKey(a.Key)
		}
	}
	if _, err := sighashes(o, p); err != nil {
		return nil, err
	}
	return p, nil
}

// Fee returns inputs minus outputs of a PSBT whose inputs carry witness UTXOs.
func Fee(p *psbt.Packet) (int64, error) {
	if p == nil || p.UnsignedTx == nil {
		return 0, errors.New("bitcoin: missing PSBT")
	}
	f, err := p.GetTxFee()
	return int64(f), err
}

// WalletError classifies an error returned by a browser wallet. UniSat (like
// EIP-1193 providers) uses code 4001 when the user cancels.
func WalletError(code int, message string) error {
	if code == 4001 || strings.Contains(strings.ToLower(message), "user rejected") || strings.Contains(strings.ToLower(message), "user cancel") {
		return fmt.Errorf("%w: %s", walletkit.ErrRejected, message)
	}
	return fmt.Errorf("bitcoin: wallet error %d: %s", code, message)
}
