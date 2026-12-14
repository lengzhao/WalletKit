package bitcoin

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"github.com/lengzhao/WalletKit/passkey"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parseTx(t *testing.T, s string) *wire.MsgTx {
	t.Helper()
	tx := new(wire.MsgTx)
	if err := tx.Deserialize(bytes.NewReader(mustHex(t, s))); err != nil {
		t.Fatal(err)
	}
	return tx
}

// BIP143 "Native P2WPKH" example, input 1.
func TestBIP143Vector(t *testing.T) {
	tx := parseTx(t, "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000")
	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	fetcher.AddPrevOut(tx.TxIn[0].PreviousOutPoint, wire.NewTxOut(625000000, mustHex(t, "2103c9f4836b9a4f77fc0d81f7bcb01b7f1b35916864b9476c241ce9fc198bd25432ac")))
	fetcher.AddPrevOut(tx.TxIn[1].PreviousOutPoint, wire.NewTxOut(600000000, mustHex(t, "00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1")))
	h, err := sigHash(kindP2WPKH, txscript.SigHashAll, tx, 1, fetcher, txscript.NewTxSigHashes(tx, fetcher))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(h[:]); got != "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670" {
		t.Fatalf("sighash %s", got)
	}
	pub, err := btcec.ParsePubKey(mustHex(t, "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357"))
	if err != nil {
		t.Fatal(err)
	}
	sig := mustHex(t, "304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee01")
	if err := verifySig(owner{kind: kindP2WPKH, output: pub}, h, sig); err != nil {
		t.Fatal(err)
	}
}

// BIP341 wallet-test-vectors.json (bitcoin/bips e35a46ec), keyPathSpending.
func TestBIP341Vectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/bip341-wallet-test-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		KeyPathSpending []struct {
			Given struct {
				RawUnsignedTx string `json:"rawUnsignedTx"`
				UtxosSpent    []struct {
					ScriptPubKey string `json:"scriptPubKey"`
					AmountSats   int64  `json:"amountSats"`
				} `json:"utxosSpent"`
			} `json:"given"`
			InputSpending []struct {
				Given struct {
					TxinIndex    int    `json:"txinIndex"`
					InternalPriv string `json:"internalPrivkey"`
					MerkleRoot   string `json:"merkleRoot"`
					HashType     uint32 `json:"hashType"`
				} `json:"given"`
				Intermediary struct {
					SigHash string `json:"sigHash"`
				} `json:"intermediary"`
				Expected struct {
					Witness []string `json:"witness"`
				} `json:"expected"`
			} `json:"inputSpending"`
		} `json:"keyPathSpending"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, kp := range v.KeyPathSpending {
		tx := parseTx(t, kp.Given.RawUnsignedTx)
		fetcher := txscript.NewMultiPrevOutFetcher(nil)
		for i, u := range kp.Given.UtxosSpent {
			fetcher.AddPrevOut(tx.TxIn[i].PreviousOutPoint, wire.NewTxOut(u.AmountSats, mustHex(t, u.ScriptPubKey)))
		}
		cache := txscript.NewTxSigHashes(tx, fetcher)
		for _, in := range kp.InputSpending {
			g := in.Given
			h, err := sigHash(kindP2TR, txscript.SigHashType(g.HashType), tx, g.TxinIndex, fetcher, cache)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(h[:]); got != in.Intermediary.SigHash {
				t.Fatalf("input %d hashType %#x: sighash %s, want %s", g.TxinIndex, g.HashType, got, in.Intermediary.SigHash)
			}
			// The expected witness signature verifies against the output key.
			outKey, err := schnorr.ParsePubKey(mustHex(t, kp.Given.UtxosSpent[g.TxinIndex].ScriptPubKey)[2:])
			if err != nil {
				t.Fatal(err)
			}
			sig, err := schnorr.ParseSignature(mustHex(t, in.Expected.Witness[0])[:64])
			if err != nil || !sig.Verify(h[:], outKey) {
				t.Fatalf("input %d: witness signature does not verify", g.TxinIndex)
			}
			// Without a script tree, KeySigner's tweak reproduces that output key.
			if g.MerkleRoot == "" {
				priv, _ := btcec.PrivKeyFromBytes(mustHex(t, g.InternalPriv))
				if !bytes.Equal(schnorr.SerializePubKey(txscript.ComputeTaprootKeyNoScript(priv.PubKey())), schnorr.SerializePubKey(outKey)) {
					t.Fatalf("input %d: BIP86 tweak mismatch", g.TxinIndex)
				}
			}
			n++
		}
	}
	if n != 7 {
		t.Fatalf("checked %d vectors", n)
	}
}

type fixture struct {
	key     *btcec.PrivateKey
	account Account
	ad      Adapter
	tx      *psbt.Packet
}

func newFixture(t *testing.T, addrType string) fixture {
	t.Helper()
	key, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewAccount(Signet, addrType, key.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	utxos := fund(t, a, 60_000, 50_000)
	p, err := BuildTransfer(a, utxos, Transfer{To: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", Amount: 100_000, FeeRate: 2})
	if err != nil {
		t.Fatal(err)
	}
	return fixture{key, a, Adapter{ChainID: Signet}, p}
}

// fund returns confirmed UTXOs of the account, each created by its own
// previous transaction so P2WPKH inputs can prove their amounts.
func fund(t testing.TB, a Account, values ...int64) []UTXO {
	t.Helper()
	addr, err := DecodeAddress(a.ChainID, a.Address)
	if err != nil {
		t.Fatal(err)
	}
	script, err := txscript.PayToAddrScript(addr)
	if err != nil {
		t.Fatal(err)
	}
	utxos := make([]UTXO, len(values))
	for i, v := range values {
		prev := wire.NewMsgTx(2)
		prev.AddTxIn(&wire.TxIn{PreviousOutPoint: wire.OutPoint{Index: uint32(i)}})
		prev.AddTxOut(wire.NewTxOut(1, []byte{txscript.OP_TRUE}))
		prev.AddTxOut(wire.NewTxOut(v, script))
		utxos[i] = UTXO{TxID: prev.TxHash().String(), Vout: 1, Value: v, Confirmed: true, PrevTx: prev}
	}
	return utxos
}

func clone(t *testing.T, p *psbt.Packet) *psbt.Packet {
	t.Helper()
	var buf bytes.Buffer
	if err := p.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	c, err := psbt.NewFromRawBytes(&buf, false)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSignVerifyFinalize(t *testing.T) {
	for _, typ := range []string{"p2wpkh", "p2tr"} {
		t.Run(typ, func(t *testing.T) {
			f := newFixture(t, typ)
			if len(f.tx.UnsignedTx.TxIn) != 2 || len(f.tx.UnsignedTx.TxOut) != 2 {
				t.Fatalf("expected 2 inputs and change, got %d/%d", len(f.tx.UnsignedTx.TxIn), len(f.tx.UnsignedTx.TxOut))
			}
			sigs, err := walletkit.Sign(context.Background(), f.ad, f.account, f.tx, NewKeySigner(f.key))
			if err != nil {
				t.Fatal(err)
			}
			signed, err := Finalize(f.ad, f.account, f.tx, sigs)
			if err != nil {
				t.Fatal(err)
			}
			// Execute the scripts with the consensus interpreter.
			fetcher := txscript.NewMultiPrevOutFetcher(nil)
			for i, in := range f.tx.Inputs {
				fetcher.AddPrevOut(signed.TxIn[i].PreviousOutPoint, in.WitnessUtxo)
			}
			cache := txscript.NewTxSigHashes(signed, fetcher)
			for i, in := range f.tx.Inputs {
				vm, err := txscript.NewEngine(in.WitnessUtxo.PkScript, signed, i, txscript.StandardVerifyFlags, nil, cache, in.WitnessUtxo.Value, fetcher)
				if err != nil {
					t.Fatal(err)
				}
				if err := vm.Execute(); err != nil {
					t.Fatalf("input %d: %v", i, err)
				}
			}
			fee, err := Fee(f.tx)
			if err != nil {
				t.Fatal(err)
			}
			vsize := (signed.SerializeSizeStripped()*3 + signed.SerializeSize() + 3) / 4
			if fee < int64(vsize)*2 || fee > int64(vsize)*2+10 {
				t.Fatalf("fee %d for vsize %d at 2 sat/vB", fee, vsize)
			}
		})
	}
}

func TestRejectsTampering(t *testing.T) {
	for _, typ := range []string{"p2wpkh", "p2tr"} {
		t.Run(typ, func(t *testing.T) {
			f := newFixture(t, typ)
			sigs, err := NewKeySigner(f.key).Sign(context.Background(), must(f.ad.SigningBytes(f.account, f.tx)))
			if err != nil {
				t.Fatal(err)
			}
			if err := f.ad.Verify(f.account, f.tx, sigs); err != nil {
				t.Fatal(err)
			}
			mutate := map[string]func(p *psbt.Packet){
				"output amount": func(p *psbt.Packet) { p.UnsignedTx.TxOut[0].Value-- },
				"output script": func(p *psbt.Packet) { p.UnsignedTx.TxOut[0].PkScript[5] ^= 1 },
				"input amount":  func(p *psbt.Packet) { p.Inputs[1].WitnessUtxo.Value++ },
				"locktime":      func(p *psbt.Packet) { p.UnsignedTx.LockTime = 1 },
			}
			for name, m := range mutate {
				c := clone(t, f.tx)
				m(c)
				if err := f.ad.Verify(f.account, c, sigs); err == nil {
					t.Errorf("%s: tampered transaction verified", name)
				}
			}
			// Wrong signer.
			other, _ := btcec.NewPrivateKey()
			bad, err := NewKeySigner(other).Sign(context.Background(), must(f.ad.SigningBytes(f.account, f.tx)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := walletkit.Sign(context.Background(), f.ad, f.account, f.tx, staticSigner(bad)); !errors.Is(err, walletkit.ErrInvalidProof) {
				t.Errorf("wrong signer: %v", err)
			}
			if _, err := Finalize(f.ad, f.account, f.tx, bad); !errors.Is(err, walletkit.ErrInvalidProof) {
				t.Errorf("finalize wrong signer: %v", err)
			}
			// Signature count and malleated encodings.
			if err := f.ad.Verify(f.account, f.tx, sigs[:1]); err == nil {
				t.Error("missing signature verified")
			}
			if typ == "p2tr" {
				if err := f.ad.Verify(f.account, f.tx, Signatures{append(sigs[0], 1), sigs[1]}); err == nil {
					t.Error("explicit sighash byte accepted for taproot")
				}
			} else {
				noType := Signatures{sigs[0][:len(sigs[0])-1], sigs[1]}
				if err := f.ad.Verify(f.account, f.tx, noType); err == nil {
					t.Error("signature without sighash byte verified")
				}
			}
		})
	}
}

type staticSigner Signatures

func (s staticSigner) Sign(context.Context, []byte) (Signatures, error) { return Signatures(s), nil }

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestRejectsWrongNetworkAndAccount(t *testing.T) {
	f := newFixture(t, "p2wpkh")
	// Adapter for another chain.
	if _, err := (Adapter{ChainID: Mainnet}).SigningBytes(f.account, f.tx); err == nil {
		t.Error("mainnet adapter accepted signet account")
	}
	// Account claims mainnet but its address is signet.
	a := f.account
	a.ChainID = Mainnet
	if _, err := (Adapter{ChainID: Mainnet}).SigningBytes(a, f.tx); err == nil {
		t.Error("signet address accepted on mainnet")
	}
	// Address not derived from the key.
	other, _ := btcec.NewPrivateKey()
	a = f.account
	a.Key = other.PubKey()
	if _, err := f.ad.SigningBytes(a, f.tx); err == nil {
		t.Error("address/key mismatch accepted")
	}
	// Mainnet recipient on signet.
	if _, err := BuildTransfer(f.account, fund(t, f.account, 1e6),
		Transfer{To: "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", Amount: 1000, FeeRate: 1}); err == nil {
		t.Error("mainnet recipient accepted on signet")
	}
	// Input owned by someone else.
	p2tr := newFixture(t, "p2tr")
	c := clone(t, f.tx)
	c.Inputs[0].WitnessUtxo = p2tr.tx.Inputs[0].WitnessUtxo
	if _, err := f.ad.SigningBytes(f.account, c); err == nil {
		t.Error("foreign input accepted")
	}
	// Non-default sighash type.
	c = clone(t, f.tx)
	c.Inputs[0].SighashType = txscript.SigHashSingle | txscript.SigHashAnyOneCanPay
	if _, err := f.ad.SigningBytes(f.account, c); err == nil {
		t.Error("SIGHASH_SINGLE|ANYONECANPAY accepted")
	}
	// Missing witness UTXO.
	c = clone(t, f.tx)
	c.Inputs[0].WitnessUtxo = nil
	if _, err := f.ad.SigningBytes(f.account, c); err == nil {
		t.Error("missing witness UTXO accepted")
	}
}

func TestPasskeyGuard(t *testing.T) {
	f := newFixture(t, "p2tr")
	payload := must(f.ad.SigningBytes(f.account, f.tx))
	const rpID, origin = "wallet.example.com", "https://wallet.example.com"
	ctx := context.Background()
	store := passkey.NewMemStore()
	svc, err := passkey.New(passkey.Config{RPID: rpID, RPDisplayName: "WalletKit", RPOrigins: []string{origin}}, store)
	if err != nil {
		t.Fatal(err)
	}
	userID := []byte("user-btc")
	store.PutUser(passkey.User{ID: userID, Name: "alice"})
	dev := virtualauthn.New(rpID, origin)
	id, opts, err := svc.BeginRegistration(ctx, userID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishRegistration(ctx, id, dev.Create(opts)); err != nil {
		t.Fatal(err)
	}
	user, _ := store.User(ctx, userID)
	intent := passkey.Intent{ChainID: Signet, Account: f.account.Address, Payload: payload, Summary: "Send from signet"}
	id, assertion, err := svc.BeginAuthorization(ctx, user, intent)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := svc.FinishAuthorization(ctx, id, intent, dev.Get(assertion, userID))
	if err != nil {
		t.Fatal(err)
	}

	tampered := clone(t, f.tx)
	tampered.UnsignedTx.TxOut[0].Value -= 1000
	if _, err := walletkit.Sign(context.Background(), f.ad, f.account, tampered, passkey.Guard[Signatures](NewKeySigner(f.key), auth)); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("tampered: %v", err)
	}
	guard := passkey.Guard[Signatures](NewKeySigner(f.key), auth)
	if _, err := walletkit.Sign(context.Background(), f.ad, f.account, f.tx, guard); err != nil {
		t.Fatal(err)
	}
	if _, err := walletkit.Sign(context.Background(), f.ad, f.account, f.tx, guard); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("replay: %v", err)
	}
}

func TestSignaturesFromPSBT(t *testing.T) {
	for _, typ := range []string{"p2wpkh", "p2tr"} {
		t.Run(typ, func(t *testing.T) {
			f := newFixture(t, typ)
			sigs := must(NewKeySigner(f.key).Sign(context.Background(), must(f.ad.SigningBytes(f.account, f.tx))))
			pub := f.key.PubKey().SerializeCompressed()

			// Partial signatures, as returned with autoFinalized=false.
			partial := clone(t, f.tx)
			for i := range partial.Inputs {
				if typ == "p2tr" {
					partial.Inputs[i].TaprootKeySpendSig = sigs[i]
				} else {
					partial.Inputs[i].PartialSigs = []*psbt.PartialSig{{PubKey: pub, Signature: sigs[i]}}
				}
			}
			// Finalized witnesses, as returned by default.
			final := clone(t, f.tx)
			tx := must(Finalize(f.ad, f.account, f.tx, sigs))
			for i := range final.Inputs {
				var buf bytes.Buffer
				if err := psbt.WriteTxWitness(&buf, tx.TxIn[i].Witness); err != nil {
					t.Fatal(err)
				}
				final.Inputs[i].FinalScriptWitness = buf.Bytes()
			}
			for name, signed := range map[string]*psbt.Packet{"partial": partial, "final": final} {
				got, err := SignaturesFromPSBT(f.account, f.tx, signed)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if err := f.ad.Verify(f.account, f.tx, got); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			}
			// A wallet that changed an output is rejected before verification.
			changed := clone(t, final)
			changed.UnsignedTx.TxOut[0].Value--
			if _, err := SignaturesFromPSBT(f.account, f.tx, changed); err == nil {
				t.Fatal("changed transaction accepted")
			}
			// Unsigned input.
			if _, err := SignaturesFromPSBT(f.account, f.tx, clone(t, f.tx)); err == nil {
				t.Fatal("unsigned PSBT accepted")
			}
		})
	}
}

func TestWalletError(t *testing.T) {
	if err := WalletError(4001, "User rejected the request."); !errors.Is(err, walletkit.ErrRejected) {
		t.Fatal(err)
	}
	if err := WalletError(0, "User Cancel"); !errors.Is(err, walletkit.ErrRejected) {
		t.Fatal(err)
	}
	if err := WalletError(-32603, "insufficient balance"); errors.Is(err, walletkit.ErrRejected) {
		t.Fatal("internal error mapped to rejection")
	}
}

func TestBuildTransferLimits(t *testing.T) {
	f := newFixture(t, "p2wpkh")
	utxos := fund(t, f.account, 10_000)
	to := f.account.Address
	if _, err := BuildTransfer(f.account, utxos, Transfer{To: to, Amount: 10_000, FeeRate: 1}); err == nil {
		t.Error("insufficient funds accepted")
	}
	if _, err := BuildTransfer(f.account, utxos, Transfer{To: to, Amount: 100, FeeRate: 1}); err == nil {
		t.Error("dust amount accepted")
	}
	if _, err := BuildTransfer(f.account, utxos, Transfer{To: to, Amount: 1000, FeeRate: 0}); err == nil {
		t.Error("zero fee rate accepted")
	}
	// Change below dust is left to the miner.
	p, err := BuildTransfer(f.account, utxos, Transfer{To: to, Amount: 9_500, FeeRate: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.UnsignedTx.TxOut) != 1 {
		t.Errorf("dust change output created")
	}
}

func FuzzParsePayload(f *testing.F) {
	fx := newFixtureF(f)
	f.Add(must(fx.ad.SigningBytes(fx.account, fx.tx)))
	f.Fuzz(func(t *testing.T, b []byte) {
		ds, err := parsePayload(b)
		if err == nil && len(ds) == 0 {
			t.Fatal("empty digest list accepted")
		}
	})
}

func newFixtureF(f *testing.F) fixture {
	key, _ := btcec.NewPrivateKey()
	a, _ := NewAccount(Signet, "p2wpkh", key.PubKey())
	p, err := BuildTransfer(a, fund(f, a, 60_000), Transfer{To: a.Address, Amount: 1000, FeeRate: 1})
	if err != nil {
		f.Fatal(err)
	}
	return fixture{key, a, Adapter{ChainID: Signet}, p}
}

// BIP143 commits each sighash only to its own input amount. Two approvals
// with different forged amounts could combine into a transaction with a
// hidden fee, so P2WPKH inputs must carry a matching previous transaction.
func TestP2WPKHRequiresPrevTx(t *testing.T) {
	f := newFixture(t, "p2wpkh")
	c := clone(t, f.tx)
	c.Inputs[0].NonWitnessUtxo = nil
	if _, err := f.ad.SigningBytes(f.account, c); err == nil {
		t.Fatal("P2WPKH input without previous transaction accepted")
	}
	c = clone(t, f.tx)
	c.Inputs[0].WitnessUtxo.Value = 10_000 // understate the amount
	if _, err := f.ad.SigningBytes(f.account, c); err == nil {
		t.Fatal("forged witness amount accepted")
	}
	utxos := fund(t, f.account, 60_000)
	utxos[0].PrevTx = nil
	if _, err := BuildTransfer(f.account, utxos, Transfer{To: f.account.Address, Amount: 1000, FeeRate: 1}); err == nil {
		t.Fatal("BuildTransfer without previous transaction")
	}
	utxos = fund(t, f.account, 60_000)
	utxos[0].Value = 70_000
	if _, err := BuildTransfer(f.account, utxos, Transfer{To: f.account.Address, Amount: 1000, FeeRate: 1}); err == nil {
		t.Fatal("BuildTransfer trusted a UTXO value contradicting its transaction")
	}
	// P2TR sighashes commit to all amounts; no previous transaction needed.
	tr := newFixture(t, "p2tr")
	if tr.tx.Inputs[0].NonWitnessUtxo != nil {
		t.Fatal("P2TR input carries a previous transaction")
	}
}

func TestOutputSumOverflow(t *testing.T) {
	f := newFixture(t, "p2tr")
	c := clone(t, f.tx)
	script := c.UnsignedTx.TxOut[0].PkScript
	for i := 0; i < 4400; i++ {
		c.UnsignedTx.AddTxOut(wire.NewTxOut(21e14, script))
		c.Outputs = append(c.Outputs, psbt.POutput{})
	}
	if _, err := f.ad.SigningBytes(f.account, c); err == nil {
		t.Fatal("overflowing outputs accepted")
	}
}
