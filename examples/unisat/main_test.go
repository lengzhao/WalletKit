package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/lengzhao/WalletKit/chains/bitcoin"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/psbt"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
)

// fakeMempool serves one confirmed UTXO (created by a transaction it can
// also serve as hex) and reports every tx as confirmed.
func fakeMempool(t *testing.T) *httptest.Server {
	var mu sync.Mutex
	txs := map[string]*wire.MsgTx{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /address/{addr}/utxo", func(w http.ResponseWriter, r *http.Request) {
		addr, err := bitcoin.DecodeAddress(bitcoin.Signet, r.PathValue("addr"))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		script, _ := txscript.PayToAddrScript(addr)
		prev := wire.NewMsgTx(2)
		prev.AddTxIn(&wire.TxIn{})
		prev.AddTxOut(wire.NewTxOut(100000, script))
		id := prev.TxHash().String()
		mu.Lock()
		txs[id] = prev
		mu.Unlock()
		io.WriteString(w, `[{"txid":"`+id+`","vout":0,"value":100000,"status":{"confirmed":true}},
			{"txid":"d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd99","vout":0,"value":500000,"status":{"confirmed":false}}]`)
	})
	mux.HandleFunc("GET /tx/{id}/hex", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tx := txs[r.PathValue("id")]
		mu.Unlock()
		if tx == nil {
			http.NotFound(w, r)
			return
		}
		var buf bytes.Buffer
		tx.Serialize(&buf)
		io.WriteString(w, hex.EncodeToString(buf.Bytes()))
	})
	mux.HandleFunc("GET /v1/fees/recommended", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"fastestFee":2,"halfHourFee":1,"hourFee":1,"economyFee":1,"minimumFee":1}`)
	})
	mux.HandleFunc("GET /tx/{id}/status", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"confirmed":true,"block_height":42}`)
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func post(t *testing.T, h http.Handler, path string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b)))
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// walletSign plays UniSat with key: sign every input of a and finalize
// (autoFinalized=true), optionally changing an output afterwards.
func walletSign(t *testing.T, key *btcec.PrivateKey, a bitcoin.Account, psbtHex string, tamper bool) string {
	t.Helper()
	raw, _ := hex.DecodeString(psbtHex)
	p, err := psbt.NewFromRawBytes(bytes.NewReader(raw), false)
	if err != nil {
		t.Fatal(err)
	}
	ad := bitcoin.Adapter{ChainID: bitcoin.Signet}
	payload, err := ad.SigningBytes(a, p)
	if err != nil {
		t.Fatal(err)
	}
	sigs, err := bitcoin.NewKeySigner(key).Sign(context.Background(), payload)
	if err != nil {
		t.Fatal(err)
	}
	for i := range p.Inputs {
		wit := [][]byte{sigs[i]}
		if p.Inputs[i].TaprootInternalKey == nil {
			wit = append(wit, key.PubKey().SerializeCompressed())
		}
		var w bytes.Buffer
		psbt.WriteTxWitness(&w, wit)
		p.Inputs[i].FinalScriptWitness = w.Bytes()
	}
	if tamper {
		p.UnsignedTx.TxOut[0].Value -= 100
	}
	var buf bytes.Buffer
	if err := p.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf.Bytes())
}

func TestUniSatFlow(t *testing.T) {
	for _, typ := range []string{"p2wpkh", "p2tr"} {
		t.Run(typ, func(t *testing.T) {
			h := newServer(&bitcoin.Client{BaseURL: fakeMempool(t).URL})
			key, _ := btcec.NewPrivateKey()
			a, err := bitcoin.NewAccount(bitcoin.Signet, typ, key.PubKey())
			if err != nil {
				t.Fatal(err)
			}
			pub := hex.EncodeToString(key.PubKey().SerializeCompressed())
			build := map[string]any{"address": a.Address, "publicKey": pub, "to": "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "amount": 5000}

			// Address that does not belong to the key.
			other, _ := btcec.NewPrivateKey()
			bad := map[string]any{"address": a.Address, "publicKey": hex.EncodeToString(other.PubKey().SerializeCompressed()), "to": a.Address, "amount": 5000}
			if code, _ := post(t, h, "/api/build", bad); code != http.StatusBadRequest {
				t.Fatalf("foreign key accepted: %d", code)
			}
			// Mainnet recipient.
			main := map[string]any{"address": a.Address, "publicKey": pub, "to": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "amount": 5000}
			if code, _ := post(t, h, "/api/build", main); code != http.StatusBadRequest {
				t.Fatalf("mainnet recipient accepted: %d", code)
			}

			// User cancels in UniSat.
			code, built := post(t, h, "/api/build", build)
			if code != 200 {
				t.Fatalf("build: %d %v", code, built)
			}
			code, out := post(t, h, "/api/verify", map[string]any{"id": built["id"], "error": map[string]any{"code": 4001, "message": "User rejected the request."}})
			if code != http.StatusConflict || out["kind"] != "rejected" {
				t.Fatalf("cancel: %d %v", code, out)
			}

			// Wallet returns a PSBT with a changed output.
			signed := walletSign(t, key, a, built["psbt"].(string), true)
			code, out = post(t, h, "/api/verify", map[string]any{"id": built["id"], "signedPsbt": signed})
			if code != http.StatusUnprocessableEntity || out["kind"] != "invalid_proof" {
				t.Fatalf("tampered: %d %v", code, out)
			}

			// Wallet signed with a different key.
			code, out = post(t, h, "/api/verify", map[string]any{"id": built["id"], "signedPsbt": walletSign(t, other, a, built["psbt"].(string), false)})
			if code != http.StatusUnprocessableEntity {
				t.Fatalf("wrong signer accepted: %v", out)
			}

			// Happy path.
			signed = walletSign(t, key, a, built["psbt"].(string), false)
			code, out = post(t, h, "/api/verify", map[string]any{"id": built["id"], "signedPsbt": signed})
			if code != 200 {
				t.Fatalf("verify: %d %v", code, out)
			}
			txid := out["txid"].(string)
			if code, out = post(t, h, "/api/pushed", map[string]any{"id": built["id"], "txid": "00" + txid[2:]}); code != http.StatusUnprocessableEntity {
				t.Fatalf("different broadcast txid accepted: %d %v", code, out)
			}
			if code, out = post(t, h, "/api/pushed", map[string]any{"id": built["id"], "txid": txid}); code != 200 {
				t.Fatalf("pushed: %d %v", code, out)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status?txid="+txid, nil))
			if rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(`"confirmed":true`)) {
				t.Fatalf("status: %d %s", rec.Code, rec.Body)
			}
		})
	}
}
