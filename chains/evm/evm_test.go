package evm_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/evm"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"github.com/lengzhao/WalletKit/passkey"
)

var ctx = context.Background()

func newSigner(t testing.TB, seed string) (*evm.KeySigner, evm.Account) {
	t.Helper()
	key, err := crypto.ToECDSA(crypto.Keccak256([]byte(seed)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := evm.NewKeySigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return s, evm.NewAccount(evm.SepoliaChainID, s.Address())
}

func sampleTx() *types.DynamicFeeTx {
	to := common.HexToAddress("0x000000000000000000000000000000000000dEaD")
	return &types.DynamicFeeTx{
		ChainID: big.NewInt(evm.SepoliaChainID), Nonce: 7,
		GasTipCap: big.NewInt(1_500_000_000), GasFeeCap: big.NewInt(30_000_000_000), Gas: 21_000,
		To: &to, Value: big.NewInt(1_000_000_000_000_000), Data: []byte{0xca, 0xfe},
		AccessList: types.AccessList{{Address: to, StorageKeys: []common.Hash{{1}}}},
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The signing hash and the signed encoding must equal go-ethereum's.
func TestTxMatchesGoEthereum(t *testing.T) {
	signer, acct := newSigner(t, "alice")
	for name, tx := range map[string]*types.DynamicFeeTx{
		"transfer":  sampleTx(),
		"no_access": func() *types.DynamicFeeTx { tx := sampleTx(); tx.AccessList, tx.Data = nil, nil; return tx }(),
		"create":    func() *types.DynamicFeeTx { tx := sampleTx(); tx.To = nil; return tx }(),
	} {
		t.Run(name, func(t *testing.T) {
			b, err := evm.TxAdapter{}.SigningBytes(acct, tx)
			if err != nil {
				t.Fatal(err)
			}
			want := types.LatestSignerForChainID(tx.ChainID).Hash(types.NewTx(tx))
			if got := crypto.Keccak256Hash(b); got != want {
				t.Fatalf("signing hash %s, go-ethereum %s", got, want)
			}
			sig, err := walletkit.Sign(ctx, evm.TxAdapter{}, acct, tx, signer)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := evm.SignedTx(acct, tx, sig)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := signed.MarshalBinary()
			var decoded types.Transaction
			if err := decoded.UnmarshalBinary(raw); err != nil {
				t.Fatal(err)
			}
			from, err := types.Sender(types.NewLondonSigner(tx.ChainID), &decoded)
			if err != nil || from != acct.Key {
				t.Fatalf("go-ethereum recovered %s, %v", from.Hex(), err)
			}
		})
	}
}

// Example from https://eips.ethereum.org/EIPS/eip-712 (assets/erc-712/Example.js in ethereum/ERCs).
const mailJSON = `{
  "types": {
    "EIP712Domain": [{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
    "Person": [{"name":"name","type":"string"},{"name":"wallet","type":"address"}],
    "Mail": [{"name":"from","type":"Person"},{"name":"to","type":"Person"},{"name":"contents","type":"string"}]
  },
  "primaryType": "Mail",
  "domain": {"name":"Ether Mail","version":"1","chainId":1,"verifyingContract":"0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},
  "message": {
    "from": {"name":"Cow","wallet":"0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
    "to": {"name":"Bob","wallet":"0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
    "contents": "Hello, Bob!"
  }
}`

func mail(t *testing.T) apitypes.TypedData {
	t.Helper()
	var d apitypes.TypedData
	if err := json.Unmarshal([]byte(mailJSON), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestTypedDataOfficialVector(t *testing.T) {
	signer, _ := newSigner(t, "cow")
	acct := evm.NewAccount(1, signer.Address())
	if acct.Address != "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826" {
		t.Fatalf("cow address %s", acct.Address)
	}
	b, err := evm.TypedDataAdapter{}.SigningBytes(acct, mail(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(b[2:34]); got != "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f" {
		t.Fatalf("domain separator %s", got)
	}
	if got := hex.EncodeToString(b[34:]); got != "c52c0ee5d84264471806290a3f2c4cecfc5490626bf912d01f240d7a274b371e" {
		t.Fatalf("struct hash %s", got)
	}
	if got := crypto.Keccak256Hash(b).Hex(); got != "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2" {
		t.Fatalf("digest %s", got)
	}
	// v=28 as returned by wallets.
	sig := mustHex(t, "4355c47d63924e8a72e509b65029052eb6c299d53a04e167c5775fd466751c9d"+
		"07299936d304c153f6443dfa05f40ff007d72911b6f72307f996231605b91562"+"1c")
	if err := (evm.TypedDataAdapter{}).Verify(acct, mail(t), sig); err != nil {
		t.Fatal(err)
	}
	if _, err := walletkit.Sign(ctx, evm.TypedDataAdapter{}, acct, mail(t), signer); err != nil {
		t.Fatal(err)
	}
}

func TestTypedDataJSON(t *testing.T) {
	b, err := evm.TypedDataJSON(mail(t))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]map[string]any
	json.Unmarshal(b, &m)
	if _, ok := m["domain"]["salt"]; ok {
		t.Fatalf("empty salt emitted: %s", b)
	}
	if id, ok := m["domain"]["chainId"].(float64); !ok || id != 1 {
		t.Fatalf("chainId not a number: %s", b)
	}
	var back apitypes.TypedData
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	signer, _ := newSigner(t, "cow")
	acct := evm.NewAccount(1, signer.Address())
	want, _ := evm.TypedDataAdapter{}.SigningBytes(acct, mail(t))
	got, err := evm.TypedDataAdapter{}.SigningBytes(acct, back)
	if err != nil || string(got) != string(want) {
		t.Fatalf("round trip changed signing bytes: %v", err)
	}
}

func TestPersonalSignVector(t *testing.T) {
	signer, acct := newSigner(t, "alice")
	b, err := evm.PersonalAdapter{}.SigningBytes(acct, []byte("Hello World"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "\x19Ethereum Signed Message:\n11Hello World" {
		t.Fatalf("preimage %q", b)
	}
	// go-ethereum accounts.TestTextHash
	if got := crypto.Keccak256Hash(b).Hex(); got != "0xa1de988600a42c4b4ab089b619297c17d53cffae5d5120d82d8a92d0bb3b78f2" {
		t.Fatalf("hash %s", got)
	}
	sig, err := walletkit.Sign(ctx, evm.PersonalAdapter{}, acct, []byte("Hello World"), signer)
	if err != nil {
		t.Fatal(err)
	}
	sig[64] += 27 // wallet form
	if err := (evm.PersonalAdapter{}).Verify(acct, []byte("Hello World"), sig); err != nil {
		t.Fatal(err)
	}
}

func TestTxRejections(t *testing.T) {
	signer, acct := newSigner(t, "alice")
	_, mallory := newSigner(t, "mallory")
	tx := sampleTx()
	sig, err := walletkit.Sign(ctx, evm.TxAdapter{}, acct, tx, signer)
	if err != nil {
		t.Fatal(err)
	}
	other := common.HexToAddress("0x1111111111111111111111111111111111111111")
	tamper := map[string]func(*types.DynamicFeeTx){
		"value":     func(t *types.DynamicFeeTx) { t.Value = big.NewInt(2) },
		"recipient": func(t *types.DynamicFeeTx) { t.To = &other },
		"data":      func(t *types.DynamicFeeTx) { t.Data = []byte{0xbe, 0xef} },
		"nonce":     func(t *types.DynamicFeeTx) { t.Nonce++ },
		"fee_cap":   func(t *types.DynamicFeeTx) { t.GasFeeCap = big.NewInt(40_000_000_000) },
		"gas":       func(t *types.DynamicFeeTx) { t.Gas++ },
		"access":    func(t *types.DynamicFeeTx) { t.AccessList = nil },
	}
	for name, f := range tamper {
		t.Run("tampered_"+name, func(t *testing.T) {
			changed := sampleTx()
			f(changed)
			if err := (evm.TxAdapter{}).Verify(acct, changed, sig); err == nil {
				t.Fatal("verified a tampered transaction")
			}
		})
	}
	t.Run("wrong_signer", func(t *testing.T) {
		if err := (evm.TxAdapter{}).Verify(mallory, tx, sig); err == nil {
			t.Fatal("verified for another account")
		}
	})
	t.Run("wrong_chain_in_tx", func(t *testing.T) {
		changed := sampleTx()
		changed.ChainID = big.NewInt(1)
		if _, err := (evm.TxAdapter{}).SigningBytes(acct, changed); err == nil {
			t.Fatal("accepted a mainnet transaction for a Sepolia account")
		}
	})
	t.Run("wrong_account_chain", func(t *testing.T) {
		if err := (evm.TxAdapter{}).Verify(evm.NewAccount(1, acct.Key), tx, sig); err == nil {
			t.Fatal("accepted Sepolia transaction for a mainnet account")
		}
	})
	t.Run("high_s", func(t *testing.T) {
		n := crypto.S256().Params().N
		s := new(big.Int).SetBytes(sig[32:64])
		flipped := append([]byte(nil), sig...)
		new(big.Int).Sub(n, s).FillBytes(flipped[32:64])
		flipped[64] ^= 1
		if err := (evm.TxAdapter{}).Verify(acct, tx, flipped); err == nil {
			t.Fatal("accepted malleated high-s signature")
		}
	})
	t.Run("bad_v", func(t *testing.T) {
		bad := append([]byte(nil), sig...)
		bad[64] = 5
		if err := (evm.TxAdapter{}).Verify(acct, tx, bad); err == nil {
			t.Fatal("accepted v=5")
		}
	})
	t.Run("short", func(t *testing.T) {
		if err := (evm.TxAdapter{}).Verify(acct, tx, sig[:64]); err == nil {
			t.Fatal("accepted 64-byte signature")
		}
	})
	t.Run("invalid_proof_from_signer", func(t *testing.T) {
		evil, _ := newSigner(t, "mallory")
		if _, err := walletkit.Sign(ctx, evm.TxAdapter{}, acct, tx, evil); !errors.Is(err, walletkit.ErrInvalidProof) {
			t.Fatalf("want ErrInvalidProof, got %v", err)
		}
		if _, err := evm.SignedTx(mallory, tx, sig); !errors.Is(err, walletkit.ErrInvalidProof) {
			t.Fatalf("SignedTx: want ErrInvalidProof, got %v", err)
		}
	})
	bad := map[string]evm.Account{
		"non_eip155":       {ChainID: "solana:devnet", Address: acct.Address, Key: acct.Key},
		"padded_chain":     {ChainID: "eip155:011155111", Address: acct.Address, Key: acct.Key},
		"address_mismatch": {ChainID: acct.ChainID, Address: mallory.Address, Key: acct.Key},
		"zero_key":         evm.NewAccount(evm.SepoliaChainID, common.Address{}),
	}
	for name, a := range bad {
		t.Run("account_"+name, func(t *testing.T) {
			if _, err := (evm.TxAdapter{}).SigningBytes(a, tx); err == nil {
				t.Fatal("accepted invalid account")
			}
		})
	}
	invalid := map[string]func(*types.DynamicFeeTx){
		"fee_below_tip": func(t *types.DynamicFeeTx) { t.GasFeeCap = big.NewInt(1) },
		"zero_gas":      func(t *types.DynamicFeeTx) { t.Gas = 0 },
		"negative":      func(t *types.DynamicFeeTx) { t.Value = big.NewInt(-1) },
		"nil_value":     func(t *types.DynamicFeeTx) { t.Value = nil },
		"presigned":     func(t *types.DynamicFeeTx) { t.V, t.R, t.S = big.NewInt(0), big.NewInt(1), big.NewInt(1) },
		"empty_create":  func(t *types.DynamicFeeTx) { t.To, t.Data = nil, nil },
	}
	for name, f := range invalid {
		t.Run("tx_"+name, func(t *testing.T) {
			changed := sampleTx()
			f(changed)
			if _, err := (evm.TxAdapter{}).SigningBytes(acct, changed); err == nil {
				t.Fatal("accepted invalid transaction")
			}
		})
	}
}

func TestTypedDataRejections(t *testing.T) {
	signer, _ := newSigner(t, "cow")
	acct := evm.NewAccount(1, signer.Address())
	sig, err := walletkit.Sign(ctx, evm.TypedDataAdapter{}, acct, mail(t), signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("tampered_message", func(t *testing.T) {
		d := mail(t)
		d.Message["contents"] = "Hello, Mallory!"
		if err := (evm.TypedDataAdapter{}).Verify(acct, d, sig); err == nil {
			t.Fatal("verified tampered message")
		}
	})
	t.Run("tampered_domain", func(t *testing.T) {
		d := mail(t)
		d.Domain.VerifyingContract = "0x1111111111111111111111111111111111111111"
		if err := (evm.TypedDataAdapter{}).Verify(acct, d, sig); err == nil {
			t.Fatal("verified tampered domain")
		}
	})
	t.Run("wrong_chain", func(t *testing.T) {
		if _, err := (evm.TypedDataAdapter{}).SigningBytes(evm.NewAccount(evm.SepoliaChainID, acct.Key), mail(t)); err == nil {
			t.Fatal("accepted mainnet domain for Sepolia account")
		}
	})
	t.Run("missing_chain", func(t *testing.T) {
		d := mail(t)
		d.Domain.ChainId = nil
		if _, err := (evm.TypedDataAdapter{}).SigningBytes(acct, d); err == nil {
			t.Fatal("accepted domain without chainId")
		}
	})
	t.Run("wrong_signer", func(t *testing.T) {
		_, bob := newSigner(t, "bob")
		if err := (evm.TypedDataAdapter{}).Verify(evm.NewAccount(1, bob.Key), mail(t), sig); err == nil {
			t.Fatal("verified for another account")
		}
	})
}

func TestPersonalRejections(t *testing.T) {
	signer, acct := newSigner(t, "alice")
	_, mallory := newSigner(t, "mallory")
	msg := []byte("Sign in to example.com\nnonce: 42")
	sig, err := walletkit.Sign(ctx, evm.PersonalAdapter{}, acct, msg, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := (evm.PersonalAdapter{}).Verify(acct, []byte("Sign in to example.com\nnonce: 43"), sig); err == nil {
		t.Fatal("verified tampered message")
	}
	if err := (evm.PersonalAdapter{}).Verify(mallory, msg, sig); err == nil {
		t.Fatal("verified for another account")
	}
	if _, err := (evm.PersonalAdapter{}).SigningBytes(acct, nil); err == nil {
		t.Fatal("accepted empty message")
	}
}

func TestWalletErrors(t *testing.T) {
	if err := evm.WalletError(4001, "User rejected the request."); !errors.Is(err, walletkit.ErrRejected) {
		t.Fatalf("4001 not ErrRejected: %v", err)
	}
	if err := evm.WalletError(4100, "unauthorized"); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("4100 not ErrUnauthorized: %v", err)
	}
	err := evm.WalletError(-32603, "internal")
	if errors.Is(err, walletkit.ErrRejected) || errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("-32603 misclassified: %v", err)
	}
	var pe *evm.ProviderError
	if !errors.As(err, &pe) || pe.Code != -32603 {
		t.Fatalf("errors.As: %v", err)
	}
}

// A passkey approves the exact EIP-1559 signing bytes; the guarded key signs
// only that transaction, once.
func TestPasskeyAuthorizedTx(t *testing.T) {
	const rpID, origin = "wallet.example.com", "https://wallet.example.com"
	store := passkey.NewMemStore()
	svc, err := passkey.New(passkey.Config{RPID: rpID, RPDisplayName: "WalletKit", RPOrigins: []string{origin}}, store)
	if err != nil {
		t.Fatal(err)
	}
	userID := []byte("user-evm")
	store.PutUser(passkey.User{ID: userID, Name: "alice", DisplayName: "Alice"})
	user := func() *passkey.User { u, _ := store.User(ctx, userID); return u }
	dev := virtualauthn.New(rpID, origin)
	id, opts, err := svc.BeginRegistration(ctx, userID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishRegistration(ctx, id, dev.Create(opts)); err != nil {
		t.Fatal(err)
	}

	signer, acct := newSigner(t, "alice")
	tx := sampleTx()
	payload, err := evm.TxAdapter{}.SigningBytes(acct, tx)
	if err != nil {
		t.Fatal(err)
	}
	intent := passkey.Intent{ChainID: acct.ChainID, Account: acct.Address, Payload: payload, Summary: "Send 0.001 ETH to 0x…dEaD on Sepolia"}
	id, assertion, err := svc.BeginAuthorization(ctx, user(), intent)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := svc.FinishAuthorization(ctx, id, intent, dev.Get(assertion, userID))
	if err != nil {
		t.Fatal(err)
	}

	guarded := passkey.Guard[[]byte](signer, auth)
	changed := sampleTx()
	changed.Value = big.NewInt(10_000_000_000_000_000)
	if _, err := walletkit.Sign(ctx, evm.TxAdapter{}, acct, changed, guarded); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("guard signed a different transaction: %v", err)
	}
	sig, err := walletkit.Sign(ctx, evm.TxAdapter{}, acct, tx, guarded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evm.SignedTx(acct, tx, sig); err != nil {
		t.Fatal(err)
	}
	if _, err := walletkit.Sign(ctx, evm.TxAdapter{}, acct, tx, guarded); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("guard signed twice: %v", err)
	}
}

// Arbitrary signature bytes must never verify for an account or panic.
func FuzzVerifySignature(f *testing.F) {
	signer, acct := newSigner(f, "alice")
	msg := []byte("walletkit fuzz")
	good, err := walletkit.Sign(ctx, evm.PersonalAdapter{}, acct, msg, signer)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add(make([]byte, 65))
	f.Fuzz(func(t *testing.T, sig []byte) {
		err := evm.PersonalAdapter{}.Verify(acct, msg, sig)
		if err == nil && len(sig) != 65 {
			t.Fatalf("accepted %d-byte signature", len(sig))
		}
	})
}
