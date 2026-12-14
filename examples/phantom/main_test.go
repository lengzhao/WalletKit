package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lengzhao/WalletKit/chains/solana"
)

// devnetStub answers the RPC calls the demo makes, like devnet would.
func devnetStub(t *testing.T) (*solana.Client, *[][]byte) {
	var sent [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int               `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "getGenesisHash":
			result = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"
		case "getLatestBlockhash":
			result = map[string]any{"value": map[string]any{"blockhash": solana.Hash{42}.String(), "lastValidBlockHeight": 1000}}
		case "sendTransaction":
			var enc string
			json.Unmarshal(req.Params[0], &enc)
			raw, _ := base64.StdEncoding.DecodeString(enc)
			sent = append(sent, raw)
			tx, _ := solana.ParseTransaction(raw)
			result = tx.ID().String()
		case "getSignatureStatuses":
			result = map[string]any{"value": []any{map[string]any{"slot": 7, "err": nil, "confirmationStatus": "confirmed"}}}
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(srv.Close)
	return solana.NewClient(srv.URL), &sent
}

type client struct {
	t *testing.T
	h http.Handler
}

func (c client) call(method, path string, body any) (int, map[string]any) {
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		c.t.Fatalf("%s %s: %s", method, path, rec.Body)
	}
	c.t.Logf("%s %s -> %d %v", method, path, rec.Code, out)
	return rec.Code, out
}

// phantomSign mimics Wallet Standard solana:signTransaction.
func phantomSign(t *testing.T, key ed25519.PrivateKey, unsigned string, change func(*solana.Message)) string {
	raw, _ := base64.StdEncoding.DecodeString(unsigned)
	tx, err := solana.ParseTransaction(raw)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(tx.Message)
	}
	payload, _ := tx.Message.Marshal()
	pub := solana.PublicKey(key.Public().(ed25519.PublicKey))
	if err := tx.SetSignature(pub, ed25519.Sign(key, payload)); err != nil {
		t.Fatal(err)
	}
	out, _ := tx.Marshal()
	return base64.StdEncoding.EncodeToString(out)
}

func TestPhantomFlow(t *testing.T) {
	rpc, sent := devnetStub(t)
	h, err := newServer(context.Background(), rpc)
	if err != nil {
		t.Fatal(err)
	}
	c := client{t, h}
	_, key, _ := ed25519.GenerateKey(nil)
	addr := solana.PublicKey(key.Public().(ed25519.PublicKey)).String()

	for _, version := range []string{"legacy", "v0"} {
		code, p := c.call("POST", "/api/transfer/prepare", map[string]any{"address": addr, "to": addr, "lamports": 1000, "version": version})
		if code != 200 {
			t.Fatal(p)
		}
		code, r := c.call("POST", "/api/transfer/submit", map[string]any{"id": p["id"], "signed": phantomSign(t, key, p["transaction"].(string), nil)})
		if code != 200 {
			t.Fatalf("submit: %v", r)
		}
		if code, _ := c.call("POST", "/api/transfer/submit", map[string]any{"id": p["id"], "signed": "x"}); code != 400 {
			t.Fatal("prepared transaction answered twice")
		}
		if code, s := c.call("GET", "/api/transfer/status?signature="+r["signature"].(string), nil); code != 200 || s["status"] != "confirmed" {
			t.Fatalf("status: %v", s)
		}
	}
	if len(*sent) != 2 {
		t.Fatalf("broadcast %d transactions, want 2", len(*sent))
	}

	// The user rejects in Phantom.
	_, p := c.call("POST", "/api/transfer/prepare", map[string]any{"address": addr, "to": addr, "lamports": 1000})
	code, r := c.call("POST", "/api/transfer/submit", map[string]any{"id": p["id"], "error": map[string]any{"code": 4001, "message": "User rejected the request."}})
	if code != http.StatusConflict || r["rejected"] != true {
		t.Fatalf("rejection: %d %v", code, r)
	}

	// The wallet returns a transaction other than the one prepared.
	_, p = c.call("POST", "/api/transfer/prepare", map[string]any{"address": addr, "to": addr, "lamports": 1000})
	changed := phantomSign(t, key, p["transaction"].(string), func(m *solana.Message) { m.Instructions[0].Data[4]++ })
	if code, _ := c.call("POST", "/api/transfer/submit", map[string]any{"id": p["id"], "signed": changed}); code != http.StatusForbidden {
		t.Fatal("accepted changed transaction")
	}

	// A different key signs.
	_, other, _ := ed25519.GenerateKey(nil)
	_, p = c.call("POST", "/api/transfer/prepare", map[string]any{"address": addr, "to": addr, "lamports": 1000})
	raw, _ := base64.StdEncoding.DecodeString(p["transaction"].(string))
	tx, _ := solana.ParseTransaction(raw)
	payload, _ := tx.Message.Marshal()
	copy(tx.Signatures[0][:], ed25519.Sign(other, payload))
	forged, _ := tx.Marshal()
	if code, _ := c.call("POST", "/api/transfer/submit", map[string]any{"id": p["id"], "signed": base64.StdEncoding.EncodeToString(forged)}); code != http.StatusForbidden {
		t.Fatal("accepted wrong signer")
	}
	if len(*sent) != 2 {
		t.Fatal("rejected transactions reached the cluster")
	}

	if code, _ := c.call("POST", "/api/transfer/prepare", map[string]any{"address": addr, "to": addr, "lamports": maxLamports + 1}); code != 400 {
		t.Fatal("accepted transfer above demo cap")
	}

	// signMessage
	_, m := c.call("POST", "/api/message/prepare", map[string]any{"address": addr})
	text := m["message"].(string)
	sig := ed25519.Sign(key, []byte(text))
	enc := base64.StdEncoding.EncodeToString
	if code, r := c.call("POST", "/api/message/verify", map[string]any{"id": m["id"], "signed": enc(sig), "signedMsg": enc([]byte(text))}); code != 200 || r["verified"] != addr {
		t.Fatalf("message verify: %v", r)
	}
	_, m = c.call("POST", "/api/message/prepare", map[string]any{"address": addr})
	if code, _ := c.call("POST", "/api/message/verify", map[string]any{"id": m["id"], "signed": enc(sig), "signedMsg": enc([]byte(text))}); code != http.StatusForbidden {
		t.Fatal("accepted signature over an old message")
	}
	_, m = c.call("POST", "/api/message/prepare", map[string]any{"address": addr})
	if code, r := c.call("POST", "/api/message/verify", map[string]any{"id": m["id"], "error": map[string]any{"code": 4001, "message": "User rejected the request."}}); code != http.StatusConflict || r["rejected"] != true {
		t.Fatal("message rejection not classified")
	}
}

func TestRefusesNonDevnet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"}`))
	}))
	defer srv.Close()
	if _, err := newServer(context.Background(), solana.NewClient(srv.URL)); err == nil {
		t.Fatal("started against mainnet")
	}
}
