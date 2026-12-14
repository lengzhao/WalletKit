package main

import (
	"bytes"
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient/simulated"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/evm"
)

// wallet stands in for MetaMask: it signs with a local key and, for
// eth_sendTransaction, signs and broadcasts itself.
type wallet struct {
	t       *testing.T
	sim     *simulated.Backend
	signer  *evm.KeySigner
	account evm.Account
	srv     *httptest.Server
}

func newWallet(t *testing.T, seed string) *wallet {
	t.Helper()
	key, _ := crypto.ToECDSA(crypto.Keccak256([]byte(seed)))
	signer, _ := evm.NewKeySigner(key)
	sim := simulated.NewBackend(types.GenesisAlloc{signer.Address(): {Balance: big.NewInt(params.Ether)}})
	t.Cleanup(func() { sim.Close() })
	s, err := newServer(context.Background(), sim.Client(), "http://sim", "https://explorer.test")
	if err != nil {
		t.Fatal(err)
	}
	s.poll = 10 * time.Millisecond
	srv := httptest.NewServer(s.routes())
	t.Cleanup(srv.Close)
	return &wallet{t, sim, signer, evm.NewAccount(s.chainID, signer.Address()), srv}
}

func (w *wallet) post(path string, body any) (int, map[string]any) {
	w.t.Helper()
	b, _ := json.Marshal(body)
	res, err := http.Post(w.srv.URL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

type prepared struct {
	ID     string            `json:"id"`
	Method string            `json:"method"`
	Params []json.RawMessage `json:"params"`
}

func (w *wallet) prepare(kind, to, value string) prepared {
	w.t.Helper()
	code, out := w.post("/api/prepare", map[string]string{"kind": kind, "from": w.account.Address, "to": to, "value": value})
	if code != http.StatusOK {
		w.t.Fatalf("prepare %s: %d %v", kind, code, out)
	}
	b, _ := json.Marshal(out)
	var p prepared
	json.Unmarshal(b, &p)
	return p
}

// send emulates eth_sendTransaction; mutate lets a test substitute fields.
func (w *wallet) send(p prepared, mutate func(*types.DynamicFeeTx)) string {
	w.t.Helper()
	var q struct {
		To                   common.Address `json:"to"`
		Value                *hexutil.Big   `json:"value"`
		Gas                  hexutil.Uint64 `json:"gas"`
		MaxFeePerGas         *hexutil.Big   `json:"maxFeePerGas"`
		MaxPriorityFeePerGas *hexutil.Big   `json:"maxPriorityFeePerGas"`
		ChainID              *hexutil.Big   `json:"chainId"`
	}
	if p.Method != "eth_sendTransaction" || json.Unmarshal(p.Params[0], &q) != nil {
		w.t.Fatalf("unexpected request %+v", p)
	}
	ctx := context.Background()
	nonce, _ := w.sim.Client().PendingNonceAt(ctx, w.account.Key)
	tx := &types.DynamicFeeTx{
		ChainID: q.ChainID.ToInt(), Nonce: nonce, GasTipCap: q.MaxPriorityFeePerGas.ToInt(),
		GasFeeCap: q.MaxFeePerGas.ToInt(), Gas: uint64(q.Gas), To: &q.To, Value: q.Value.ToInt(),
	}
	if mutate != nil {
		mutate(tx)
	}
	sig, err := walletkit.Sign(ctx, evm.TxAdapter{}, w.account, tx, w.signer)
	if err != nil {
		w.t.Fatal(err)
	}
	hash, err := evm.Broadcast(ctx, w.sim.Client(), w.account, tx, sig)
	if err != nil {
		w.t.Fatal(err)
	}
	w.sim.Commit()
	return hash.Hex()
}

// sign emulates personal_sign and eth_signTypedData_v4, returning v = 27/28.
func (w *wallet) sign(p prepared, signer walletkit.Signer[[]byte]) string {
	w.t.Helper()
	ctx := context.Background()
	var sig []byte
	var err error
	switch p.Method {
	case "personal_sign":
		var msg hexutil.Bytes
		json.Unmarshal(p.Params[0], &msg)
		sig, err = signer.Sign(ctx, mustBytes(evm.PersonalAdapter{}.SigningBytes(w.account, msg)))
	case "eth_signTypedData_v4":
		var raw string
		json.Unmarshal(p.Params[1], &raw)
		var data apitypes.TypedData
		if err := json.Unmarshal([]byte(raw), &data); err != nil {
			w.t.Fatal(err)
		}
		sig, err = signer.Sign(ctx, mustBytes(evm.TypedDataAdapter{}.SigningBytes(w.account, data)))
	default:
		w.t.Fatalf("unexpected method %s", p.Method)
	}
	if err != nil {
		w.t.Fatal(err)
	}
	sig[64] += 27
	return hexutil.Encode(sig)
}

func mustBytes(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

func TestMetaMaskFlow(t *testing.T) {
	w := newWallet(t, "alice")
	bob := "0x000000000000000000000000000000000000b0b0"

	t.Run("send_transaction", func(t *testing.T) {
		p := w.prepare("tx", bob, "0.001")
		code, out := w.post("/api/finish", map[string]any{"id": p.ID, "result": w.send(p, nil)})
		if code != http.StatusOK || out["status"] != "success" {
			t.Fatalf("%d %v", code, out)
		}
		bal, _ := w.sim.Client().BalanceAt(context.Background(), common.HexToAddress(bob), nil)
		if bal.Cmp(big.NewInt(params.Ether/1000)) != 0 {
			t.Fatalf("bob balance %v", bal)
		}
	})
	t.Run("reused_transaction_hash", func(t *testing.T) {
		p1 := w.prepare("tx", bob, "0.001")
		hash := w.send(p1, nil)
		p2 := w.prepare("tx", bob, "0.001") // a second request for the same payment
		if code, out := w.post("/api/finish", map[string]any{"id": p1.ID, "result": hash}); code != http.StatusOK {
			t.Fatalf("%d %v", code, out)
		}
		if code, out := w.post("/api/finish", map[string]any{"id": p2.ID, "result": hash}); code != http.StatusForbidden {
			t.Fatalf("one payment completed two requests: %d %v", code, out)
		}
	})
	t.Run("substituted_transaction", func(t *testing.T) {
		p := w.prepare("tx", bob, "0.001")
		hash := w.send(p, func(tx *types.DynamicFeeTx) { tx.Value = big.NewInt(params.Ether / 100) })
		if code, out := w.post("/api/finish", map[string]any{"id": p.ID, "result": hash}); code != http.StatusForbidden || out["class"] != "invalid_proof" {
			t.Fatalf("%d %v", code, out)
		}
	})
	for _, kind := range []string{"personal", "typed"} {
		t.Run(kind, func(t *testing.T) {
			p := w.prepare(kind, "", "")
			if code, out := w.post("/api/finish", map[string]any{"id": p.ID, "result": w.sign(p, w.signer)}); code != http.StatusOK || out["verified"] != true {
				t.Fatalf("%d %v", code, out)
			}
		})
		t.Run(kind+"_wrong_signer", func(t *testing.T) {
			key, _ := crypto.GenerateKey()
			other, _ := evm.NewKeySigner(key)
			p := w.prepare(kind, "", "")
			if code, out := w.post("/api/finish", map[string]any{"id": p.ID, "result": w.sign(p, other)}); code != http.StatusForbidden || out["class"] != "invalid_proof" {
				t.Fatalf("%d %v", code, out)
			}
		})
	}
	t.Run("user_rejected", func(t *testing.T) {
		p := w.prepare("typed", "", "")
		code, out := w.post("/api/finish", map[string]any{"id": p.ID, "error": map[string]any{"code": 4001, "message": "MetaMask Tx Signature: User denied transaction signature."}})
		if code != http.StatusConflict || out["class"] != "rejected" {
			t.Fatalf("%d %v", code, out)
		}
	})
	t.Run("replayed_request", func(t *testing.T) {
		p := w.prepare("personal", "", "")
		sig := w.sign(p, w.signer)
		w.post("/api/finish", map[string]any{"id": p.ID, "result": sig})
		if code, out := w.post("/api/finish", map[string]any{"id": p.ID, "result": sig}); code != http.StatusForbidden || out["class"] != "unauthorized" {
			t.Fatalf("%d %v", code, out)
		}
	})
}

func TestParseEther(t *testing.T) {
	for in, want := range map[string]string{"": "0", "0": "0", "1": "1000000000000000000", "0.001": "1000000000000000", ".5": "500000000000000000"} {
		got, err := parseEther(in)
		if err != nil || got.String() != want {
			t.Errorf("parseEther(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"-1", "1.2.3", "abc", "0.0000000000000000001", "+1"} {
		if _, err := parseEther(in); err == nil {
			t.Errorf("parseEther(%q) accepted", in)
		}
	}
}
