package solana_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/lengzhao/WalletKit/chains/solana"
)

// fakeCluster is a scripted JSON-RPC node.
type fakeCluster struct {
	mu       sync.Mutex
	statuses []string // successive getSignatureStatuses values; last one repeats
	height   uint64
	sent     []*solana.Transaction
}

func (f *fakeCluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     uint64            `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var result any
	var rpcErr any
	switch req.Method {
	case "getGenesisHash":
		result = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"
	case "getLatestBlockhash":
		result = map[string]any{"context": map[string]any{"slot": 1}, "value": map[string]any{"blockhash": solana.Hash{7}.String(), "lastValidBlockHeight": 150}}
	case "getBlockHeight":
		result = f.height
	case "sendTransaction", "simulateTransaction":
		var enc string
		json.Unmarshal(req.Params[0], &enc)
		raw, _ := base64.StdEncoding.DecodeString(enc)
		tx, err := solana.ParseTransaction(raw)
		if err == nil {
			err = tx.Verify()
		}
		if err != nil {
			rpcErr = map[string]any{"code": -32003, "message": "Transaction signature verification failure"}
			break
		}
		if req.Method == "sendTransaction" {
			f.sent = append(f.sent, tx)
			result = tx.ID().String()
		} else {
			result = map[string]any{"value": map[string]any{"err": map[string]any{"InstructionError": []any{0, "Custom"}}, "logs": []string{"log"}, "unitsConsumed": 150}}
		}
	case "getSignatureStatuses":
		s := f.statuses[0]
		if len(f.statuses) > 1 {
			f.statuses = f.statuses[1:]
		}
		result = map[string]any{"value": []json.RawMessage{json.RawMessage(s)}}
	default:
		rpcErr = map[string]any{"code": -32601, "message": "Method not found"}
	}
	resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	if rpcErr != nil {
		resp["error"] = rpcErr
	} else {
		resp["result"] = result
	}
	json.NewEncoder(w).Encode(resp)
}

func newFake(t *testing.T, f *fakeCluster) *solana.Client {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c := solana.NewClient(srv.URL)
	c.PollInterval = time.Millisecond
	return c
}

func signedTransfer(t *testing.T, bh solana.Hash) *solana.Transaction {
	_, priv, _ := ed25519.GenerateKey(nil)
	key := solana.PublicKey(priv.Public().(ed25519.PublicKey))
	m := transfer(t, solana.V0, key, solana.PublicKey{1}, 10, bh)
	payload, _ := m.Marshal()
	tx := solana.NewTransaction(m)
	if err := tx.SetSignature(key, ed25519.Sign(priv, payload)); err != nil {
		t.Fatal(err)
	}
	return tx
}

func TestClientSendAndConfirm(t *testing.T) {
	ctx := context.Background()
	f := &fakeCluster{statuses: []string{"null", `{"slot":5,"confirmations":0,"err":null,"confirmationStatus":"processed"}`, `{"slot":5,"confirmations":null,"err":null,"confirmationStatus":"confirmed"}`}}
	c := newFake(t, f)
	id, err := c.ChainID(ctx)
	if err != nil || id != solana.Devnet {
		t.Fatalf("chain id %q, %v", id, err)
	}
	bh, last, err := c.LatestBlockhash(ctx, solana.Confirmed)
	if err != nil || bh != (solana.Hash{7}) || last != 150 {
		t.Fatalf("blockhash %v %d %v", bh, last, err)
	}
	tx := signedTransfer(t, bh)
	sig, err := c.Send(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	if sig != tx.ID() || len(f.sent) != 1 {
		t.Fatal("unexpected send result")
	}
	st, err := c.WaitForConfirmation(ctx, sig, solana.Confirmed, last)
	if err != nil || st.ConfirmationStatus != solana.Confirmed {
		t.Fatalf("status %+v, %v", st, err)
	}

	sim, err := c.Simulate(ctx, tx)
	if err != nil || sim.Err == nil || sim.UnitsConsumed != 150 {
		t.Fatalf("simulate %+v, %v", sim, err)
	}

	unsigned := solana.NewTransaction(tx.Message)
	if _, err := c.Send(ctx, unsigned); err == nil {
		t.Fatal("sent unsigned transaction")
	}
	if len(f.sent) != 1 {
		t.Fatal("unsigned transaction reached the node")
	}
}

func TestClientFailures(t *testing.T) {
	ctx := context.Background()
	tx := signedTransfer(t, solana.Hash{7})

	failed := newFake(t, &fakeCluster{statuses: []string{`{"slot":5,"err":{"InstructionError":[0,{"Custom":1}]},"confirmationStatus":"confirmed"}`}})
	var txErr *solana.TxError
	if _, err := failed.WaitForConfirmation(ctx, tx.ID(), solana.Confirmed, 150); !errors.As(err, &txErr) {
		t.Fatalf("want TxError, got %v", err)
	}

	expired := newFake(t, &fakeCluster{statuses: []string{"null"}, height: 151})
	if _, err := expired.WaitForConfirmation(ctx, tx.ID(), solana.Confirmed, 150); !errors.Is(err, solana.ErrExpired) {
		t.Fatalf("want ErrExpired, got %v", err)
	}

	pending := newFake(t, &fakeCluster{statuses: []string{"null"}, height: 10})
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err := pending.WaitForConfirmation(short, tx.ID(), solana.Confirmed, 150); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline, got %v", err)
	}

	var rpcErr *solana.RPCError
	if _, err := pending.Balance(ctx, solana.PublicKey{1}, solana.Confirmed); !errors.As(err, &rpcErr) || rpcErr.Code != -32601 {
		t.Fatalf("want RPCError, got %v", err)
	}
}
