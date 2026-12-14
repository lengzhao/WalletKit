package keystore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/bitcoin"
	"github.com/lengzhao/WalletKit/chains/evm"
	"github.com/lengzhao/WalletKit/chains/solana"
)

// testParams is the minimum allowed cost, to keep tests fast.
var testParams = Params{Time: minTime, MemoryKiB: minMemoryKiB, Threads: 1}

var pass = []byte("correct horse battery staple")

func generate(t testing.TB, c Curve) []byte {
	t.Helper()
	data, err := Generate(c, pass, testParams)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func open(t testing.TB, data []byte) *Key {
	t.Helper()
	k, err := Open(data, pass)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Close)
	return k
}

func TestRoundTripKnownKeys(t *testing.T) {
	secp := bytes.Repeat([]byte{0x11}, 32)
	priv, _ := btcec.PrivKeyFromBytes(secp)
	seed := bytes.Repeat([]byte{0x22}, 32)
	for _, tc := range []struct {
		curve  Curve
		secret []byte
		pub    []byte
	}{
		{Secp256k1, secp, priv.PubKey().SerializeCompressed()},
		{Ed25519, seed, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)},
	} {
		data, err := Encrypt(tc.curve, tc.secret, pass, testParams)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, tc.secret) || strings.Contains(string(data), "1111111111") || strings.Contains(string(data), "2222222222") {
			t.Fatalf("%s: plaintext secret in file", tc.curve)
		}
		c, pub, err := Inspect(data)
		if err != nil || c != tc.curve || !bytes.Equal(pub, tc.pub) {
			t.Fatalf("%s: Inspect = %s %x %v", tc.curve, c, pub, err)
		}
		k := open(t, data)
		if k.Curve() != tc.curve || !bytes.Equal(k.PublicKey(), tc.pub) {
			t.Fatalf("%s: opened wrong key", tc.curve)
		}
	}
}

func TestWrongPassphrase(t *testing.T) {
	data := generate(t, Ed25519)
	for _, p := range [][]byte{[]byte("wrong"), nil, append(bytes.Clone(pass), 0)} {
		if _, err := Open(data, p); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("passphrase %q: err = %v, want ErrDecrypt", p, err)
		}
	}
}

func TestTamperedFile(t *testing.T) {
	data := generate(t, Secp256k1)
	var f map[string]any
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	other := generate(t, Secp256k1)
	var g map[string]any
	json.Unmarshal(other, &g)

	flipHex := func(s string) string {
		b := []byte(s)
		if b[0] == '0' {
			b[0] = '1'
		} else {
			b[0] = '0'
		}
		return string(b)
	}
	cases := map[string]struct {
		edit func(m map[string]any)
		want error
	}{
		"ciphertext": {func(m map[string]any) { m["ciphertext"] = flipHex(m["ciphertext"].(string)) }, ErrDecrypt},
		"nonce": {func(m map[string]any) {
			m["cipher"].(map[string]any)["nonce"] = flipHex(m["cipher"].(map[string]any)["nonce"].(string))
		}, ErrDecrypt},
		"salt": {func(m map[string]any) {
			m["kdf"].(map[string]any)["salt"] = flipHex(m["kdf"].(map[string]any)["salt"].(string))
		}, ErrDecrypt},
		"public key swap":  {func(m map[string]any) { m["public_key"] = g["public_key"] }, ErrDecrypt},
		"kdf time":         {func(m map[string]any) { m["kdf"].(map[string]any)["time"] = 2 }, ErrDecrypt},
		"kdf threads":      {func(m map[string]any) { m["kdf"].(map[string]any)["threads"] = 2 }, ErrDecrypt},
		"curve swap":       {func(m map[string]any) { m["curve"] = "ed25519"; m["public_key"] = strings.Repeat("ab", 32) }, ErrDecrypt},
		"truncated ct":     {func(m map[string]any) { m["ciphertext"] = m["ciphertext"].(string)[2:] }, ErrFormat},
		"unknown curve":    {func(m map[string]any) { m["curve"] = "p256" }, ErrFormat},
		"unknown kdf":      {func(m map[string]any) { m["kdf"].(map[string]any)["name"] = "scrypt" }, ErrFormat},
		"unknown cipher":   {func(m map[string]any) { m["cipher"].(map[string]any)["name"] = "aes-256-gcm" }, ErrFormat},
		"weak kdf":         {func(m map[string]any) { m["kdf"].(map[string]any)["memory_kib"] = 1024 }, ErrFormat},
		"huge kdf":         {func(m map[string]any) { m["kdf"].(map[string]any)["memory_kib"] = 1 << 30 }, ErrFormat},
		"extra field":      {func(m map[string]any) { m["mac"] = "00" }, ErrFormat},
		"bad hex":          {func(m map[string]any) { m["ciphertext"] = "zz" }, ErrFormat},
		"missing pubkey":   {func(m map[string]any) { delete(m, "public_key") }, ErrFormat},
		"version 2":        {func(m map[string]any) { m["version"] = 2 }, ErrVersion},
		"version 0":        {func(m map[string]any) { m["version"] = 0 }, ErrVersion},
		"missing version":  {func(m map[string]any) { delete(m, "version") }, ErrFormat},
		"version string":   {func(m map[string]any) { m["version"] = "1" }, ErrFormat},
		"geth v3 keystore": {func(m map[string]any) { clear(m); m["version"] = 3; m["crypto"] = map[string]any{} }, ErrVersion},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			m := map[string]any{}
			json.Unmarshal(data, &m)
			tc.edit(m)
			b, _ := json.Marshal(m)
			k, err := Open(b, pass)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if k != nil {
				t.Fatal("key returned on error")
			}
		})
	}
	for name, b := range map[string][]byte{
		"empty":    nil,
		"not json": []byte("hello"),
		"trailing": append(bytes.Clone(data), []byte(` {}`)...),
		"array":    []byte(`[1]`),
	} {
		if _, err := Open(b, pass); !errors.Is(err, ErrFormat) {
			t.Fatalf("%s: err = %v, want ErrFormat", name, err)
		}
	}
}

func TestEncryptRejects(t *testing.T) {
	n := btcec.S256().N.FillBytes(make([]byte, 32))
	for name, tc := range map[string]struct {
		c      Curve
		secret []byte
		pass   []byte
		p      Params
	}{
		"empty passphrase": {Ed25519, make([]byte, 32), nil, testParams},
		"short secret":     {Ed25519, make([]byte, 31), pass, testParams},
		"zero scalar":      {Secp256k1, make([]byte, 32), pass, testParams},
		"scalar = n":       {Secp256k1, n, pass, testParams},
		"unknown curve":    {"p256", make([]byte, 32), pass, testParams},
		"weak params":      {Ed25519, make([]byte, 32), pass, Params{1, 1024, 1}},
		"zero threads":     {Ed25519, make([]byte, 32), pass, Params{1, minMemoryKiB, 0}},
	} {
		if _, err := Encrypt(tc.c, tc.secret, tc.pass, tc.p); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestDefaultParamsValid(t *testing.T) {
	if err := DefaultParams.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSaveDoesNotOverwrite(t *testing.T) {
	data := generate(t, Ed25519)
	path := filepath.Join(t.TempDir(), "key.json")
	if err := Save(path, data); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode())
	}
	if err := Save(path, generate(t, Ed25519)); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite: %v", err)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, data) {
		t.Fatal("file changed")
	}
	if err := Save(filepath.Join(t.TempDir(), "bad.json"), []byte("{}")); err == nil {
		t.Fatal("saved malformed file")
	}
}

func TestSolanaSigner(t *testing.T) {
	k := open(t, generate(t, Ed25519))
	signer, err := k.Ed25519()
	if err != nil {
		t.Fatal(err)
	}
	var pub solana.PublicKey
	copy(pub[:], k.PublicKey())
	acc := solana.NewAccount(solana.Devnet, pub)
	ad := solana.TextAdapter{ChainID: solana.Devnet}
	if _, err := walletkit.Sign(context.Background(), ad, acc, "hello from keystore", signer); err != nil {
		t.Fatal(err)
	}
	if _, err := k.EVM(); err == nil {
		t.Fatal("ed25519 key produced EVM signer")
	}
}

func TestEVMSigner(t *testing.T) {
	k := open(t, generate(t, Secp256k1))
	signer, err := k.EVM()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := crypto.DecompressPubkey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	acc := evm.NewAccount(11155111, crypto.PubkeyToAddress(*pub))
	to := common.HexToAddress("0x000000000000000000000000000000000000dEaD")
	tx := &types.DynamicFeeTx{
		ChainID: uint256.NewInt(11155111).ToBig(), Nonce: 1, GasTipCap: uint256.NewInt(1).ToBig(),
		GasFeeCap: uint256.NewInt(2).ToBig(), Gas: 21000, To: &to, Value: uint256.NewInt(1).ToBig(),
	}
	for i := 0; i < 20; i++ { // exercise both recovery ids
		tx.Nonce = uint64(i)
		sig, err := walletkit.Sign(context.Background(), evm.TxAdapter{}, acc, tx, signer)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := evm.SignedTx(acc, tx, sig); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := walletkit.Sign(context.Background(), evm.PersonalAdapter{}, acc, []byte("hi"), signer); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Ed25519(); err == nil {
		t.Fatal("secp256k1 key produced Ed25519 signer")
	}
}

func TestBitcoinSigner(t *testing.T) {
	k := open(t, generate(t, Secp256k1))
	signer, err := k.Bitcoin()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := btcec.ParsePubKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"p2wpkh", "p2tr"} {
		acc, err := bitcoin.NewAccount(bitcoin.Signet, kind, pub)
		if err != nil {
			t.Fatal(err)
		}
		p := transfer(t, acc)
		if _, err := walletkit.Sign(context.Background(), bitcoin.Adapter{ChainID: acc.ChainID}, acc, p, signer); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
	}
}

func TestClose(t *testing.T) {
	k := open(t, generate(t, Ed25519))
	signer, _ := k.Ed25519()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := signer.Sign(context.Background(), []byte("x")); err != nil && !errors.Is(err, ErrClosed) {
				t.Error(err)
			}
		}()
	}
	k.Close()
	wg.Wait()
	if _, err := signer.Sign(context.Background(), []byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("after Close: %v", err)
	}
	k.Close() // idempotent
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	k2 := open(t, generate(t, Ed25519))
	s2, _ := k2.Ed25519()
	if _, err := s2.Sign(ctx, []byte("x")); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx: %v", err)
	}
}

// The session-sealed secret must not appear in the Key in plaintext.
func TestNoPlaintextInKey(t *testing.T) {
	seed := bytes.Repeat([]byte{0x5a}, 32)
	data, err := Encrypt(Ed25519, seed, pass, testParams)
	if err != nil {
		t.Fatal(err)
	}
	k := open(t, data)
	if bytes.Contains(k.sealed, seed) || bytes.Contains(k.session, seed) {
		t.Fatal("plaintext seed held by Key")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(generate(f, Ed25519))
	f.Add(generate(f, Secp256k1))
	f.Add([]byte(`{"version":1}`))
	f.Add([]byte(`{"version":3,"crypto":{}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := parse(data)
		if err != nil {
			if got != nil {
				t.Fatal("file returned with error")
			}
			return
		}
		if err := got.params().validate(); err != nil {
			t.Fatal("accepted invalid params")
		}
	})
}

// FuzzOpen mutates a valid file: Open must either fail or return the same key.
func FuzzOpen(f *testing.F) {
	data := generate(f, Secp256k1)
	want := open(f, data).PublicKey()
	f.Add(uint16(0), byte(1))
	f.Add(uint16(200), byte(0x20))
	f.Fuzz(func(t *testing.T, pos uint16, x byte) {
		b := bytes.Clone(data)
		b[int(pos)%len(b)] ^= x
		k, err := Open(b, pass)
		if err != nil {
			return
		}
		defer k.Close()
		if !bytes.Equal(k.PublicKey(), want) {
			t.Fatalf("mutated file opened to a different key")
		}
	})
}

// transfer builds a signet PSBT spending one UTXO of acc back to itself.
func transfer(t *testing.T, acc bitcoin.Account) *psbt.Packet {
	t.Helper()
	addr, err := bitcoin.DecodeAddress(acc.ChainID, acc.Address)
	if err != nil {
		t.Fatal(err)
	}
	script, _ := txscript.PayToAddrScript(addr)
	prev := wire.NewMsgTx(2)
	prev.AddTxIn(&wire.TxIn{})
	prev.AddTxOut(wire.NewTxOut(50_000, script))
	u := bitcoin.UTXO{TxID: prev.TxHash().String(), Value: 50_000, Confirmed: true, PrevTx: prev}
	p, err := bitcoin.BuildTransfer(acc, []bitcoin.UTXO{u}, bitcoin.Transfer{To: acc.Address, Amount: 10_000, FeeRate: 1})
	if err != nil {
		t.Fatal(err)
	}
	return p
}
