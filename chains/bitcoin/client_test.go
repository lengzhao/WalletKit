package bitcoin

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	walletkit "github.com/lengzhao/WalletKit"

	"github.com/btcsuite/btcd/btcutil"
)

func TestClient(t *testing.T) {
	f := newFixture(t, "p2wpkh")
	tx := must(Finalize(f.ad, f.account, f.tx, must(NewKeySigner(f.key).Sign(context.Background(), must(f.ad.SigningBytes(f.account, f.tx))))))
	txid := tx.TxHash().String()
	polls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /address/{addr}/utxo", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"txid":"`+txid+`","vout":1,"value":1234,"status":{"confirmed":true,"block_height":5}}]`)
	})
	mux.HandleFunc("GET /v1/fees/recommended", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"fastestFee":3,"halfHourFee":2,"hourFee":1,"economyFee":1,"minimumFee":1}`)
	})
	mux.HandleFunc("POST /tx", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		raw, err := hex.DecodeString(string(b))
		if err != nil {
			http.Error(w, "bad hex", 400)
			return
		}
		got, err := btcutil.NewTxFromBytes(raw)
		if err != nil {
			http.Error(w, "sendrawtransaction RPC error: TX decode failed", 400)
			return
		}
		io.WriteString(w, got.Hash().String())
	})
	prev := f.tx.Inputs[0].NonWitnessUtxo
	mux.HandleFunc("GET /tx/{id}/hex", func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		prev.Serialize(&buf)
		io.WriteString(w, hex.EncodeToString(buf.Bytes())) // same tx for every id
	})
	mux.HandleFunc("GET /tx/{id}/status", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != txid {
			http.NotFound(w, r)
			return
		}
		if polls++; polls < 3 {
			io.WriteString(w, `{"confirmed":false}`)
			return
		}
		io.WriteString(w, `{"confirmed":true,"block_height":`+strconv.Itoa(200000)+`,"block_hash":"00ab","block_time":1}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &Client{BaseURL: srv.URL}
	ctx := context.Background()

	utxos, err := c.UTXOs(ctx, f.account.Address)
	if err != nil || len(utxos) != 1 || utxos[0].Value != 1234 || !utxos[0].Confirmed {
		t.Fatalf("utxos %+v %v", utxos, err)
	}
	if got, err := c.Transaction(ctx, prev.TxHash().String()); err != nil || got.TxHash() != prev.TxHash() {
		t.Fatalf("transaction: %v", err)
	}
	if _, err := c.Transaction(ctx, txid); err == nil {
		t.Fatal("explorer substituted a different transaction")
	}
	if err := c.LoadPrevTxs(ctx, utxos); err == nil {
		t.Fatal("LoadPrevTxs accepted a mismatched transaction")
	}
	if fees, err := c.Fees(ctx); err != nil || fees.HalfHour != 2 {
		t.Fatalf("fees %+v %v", fees, err)
	}
	if got, err := c.Broadcast(ctx, tx); err != nil || got != txid {
		t.Fatalf("broadcast %s %v", got, err)
	}
	st, err := c.WaitConfirmed(ctx, txid, time.Millisecond)
	if err != nil || !st.Confirmed || st.BlockHeight != 200000 {
		t.Fatalf("status %+v %v", st, err)
	}
	if _, err := c.TxStatus(ctx, "00"+txid[2:]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown tx: %v", err)
	}
	if _, err := c.TxStatus(ctx, "../x"); err == nil {
		t.Fatal("invalid txid accepted")
	}
	ctx2, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err := c.WaitConfirmed(ctx2, "00"+txid[2:], time.Millisecond); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrNotFound) {
		t.Fatalf("wait timeout: %v", err)
	}
}

// TestSignetBroadcast spends real signet coins. It sends Amount back to the
// account itself, so only the fee is lost. Enable with:
//
//	WALLETKIT_BTC_SIGNET_WIF=<WIF private key> \
//	WALLETKIT_BTC_SIGNET_TYPE=p2wpkh|p2tr \
//	go test -run TestSignetBroadcast -v -timeout 90m ./chains/bitcoin
//
// Optional: WALLETKIT_BTC_SIGNET_API (default mempool.space signet),
// WALLETKIT_BTC_SIGNET_TO (recipient, default the account itself).
func TestSignetBroadcast(t *testing.T) {
	wif := os.Getenv("WALLETKIT_BTC_SIGNET_WIF")
	if wif == "" {
		t.Skip("WALLETKIT_BTC_SIGNET_WIF not set")
	}
	w, err := btcutil.DecodeWIF(wif)
	if err != nil {
		t.Fatal(err)
	}
	typ := os.Getenv("WALLETKIT_BTC_SIGNET_TYPE")
	if typ == "" {
		typ = "p2wpkh"
	}
	a, err := NewAccount(Signet, typ, w.PrivKey.PubKey())
	if err != nil {
		t.Fatal(err)
	}
	api := os.Getenv("WALLETKIT_BTC_SIGNET_API")
	if api == "" {
		api = SignetAPI
	}
	to := os.Getenv("WALLETKIT_BTC_SIGNET_TO")
	if to == "" {
		to = a.Address
	}
	c := &Client{BaseURL: api}
	ctx, cancel := context.WithTimeout(context.Background(), 85*time.Minute)
	defer cancel()
	t.Logf("account %s (%s)", a.Address, typ)

	all, err := c.UTXOs(ctx, a.Address)
	if err != nil {
		t.Fatal(err)
	}
	var utxos []UTXO
	for _, u := range all {
		if u.Confirmed {
			utxos = append(utxos, u)
		}
	}
	if err := c.LoadPrevTxs(ctx, utxos); err != nil {
		t.Fatal(err)
	}
	fees, err := c.Fees(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rate := max(fees.HalfHour, 1)
	p, err := BuildTransfer(a, utxos, Transfer{To: to, Amount: 1000, FeeRate: rate})
	if err != nil {
		t.Fatalf("%v (fund %s from a signet faucet)", err, a.Address)
	}
	ad := Adapter{ChainID: Signet}
	sigs, err := walletkit.Sign(ctx, ad, a, p, NewKeySigner(w.PrivKey))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := Finalize(ad, a, p, sigs)
	if err != nil {
		t.Fatal(err)
	}
	txid, err := c.Broadcast(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("broadcast %s at %d sat/vB; waiting for a block (signet ~10 min)", txid, rate)
	st, err := c.WaitConfirmed(ctx, txid, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("confirmed in block %d (%s)", st.BlockHeight, st.BlockHash)
}
