package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"log"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"time"

	capasset "github.com/lengzhao/GoChainKit/cap/asset"
	query "github.com/lengzhao/GoChainKit/cap/query/account"
	sig "github.com/lengzhao/GoChainKit/cap/signer"
	accountclient "github.com/lengzhao/GoChainKit/client/account"
	"github.com/lengzhao/GoChainKit/client/gateway"
	"github.com/lengzhao/GoChainKit/common/asset"
	"github.com/lengzhao/GoChainKit/model/account"
	wallet "github.com/lengzhao/GoChainKit/wallet/account"
	"github.com/lengzhao/WalletKit/passkey"
)

const origin = "http://localhost:18705"

//go:embed index.html app.mjs vault.mjs
var files embed.FS

type browser struct{ key, signature []byte }

func (b browser) PublicKey(context.Context) (sig.PublicKey, error) {
	return sig.PublicKey{Algorithm: account.KeyAlgorithm, Bytes: b.key}, nil
}

// Mirror the private frame function in GoChainKit keystore/ed25519.
func frame(d sig.Domain, p []byte) ([]byte, error) {
	if d.Chain == "" || d.Purpose == "" || d.Version == "" {
		return nil, fmt.Errorf("ed25519: incomplete signing domain")
	}
	b := []byte("GoChainKit/sign/ed25519/v1\x00")
	for _, v := range [][]byte{[]byte(d.Chain), []byte(d.Purpose), []byte(d.Version), p} {
		b = binary.BigEndian.AppendUint64(b, uint64(len(v)))
		b = append(b, v...)
	}
	return b, nil
}

func (b browser) Sign(_ context.Context, d sig.Domain, p []byte) ([]byte, error) {
	msg, e := frame(d, p)
	if e != nil || !ed25519.Verify(b.key, msg, b.signature) {
		return nil, errors.New("invalid wallet signature")
	}
	return b.signature, nil
}

type pending struct {
	expires  time.Time
	key      []byte
	intent   passkey.Intent
	platform *query.Platform
	tx       account.Transaction
}
type server struct {
	gw       *gateway.Gateway
	store    *passkey.MemStore
	svc      *passkey.Service
	mu       sync.Mutex
	requests map[string]pending
	next     time.Time
	claims   map[string]time.Time
}
type object map[string]any
type request struct {
	Key, Signature []byte
	ID, To, Amount string
	Credential     json.RawMessage
}

func (s *server) save(id string, p pending) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.requests {
		if time.Now().After(v.expires) {
			delete(s.requests, k)
		}
	}
	s.requests[id] = p
}
func (s *server) take(id string) (pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.requests[id]
	delete(s.requests, id)
	if !ok || time.Now().After(p.expires) {
		return pending{}, errors.New("unknown, used or expired request")
	}
	return p, nil
}
func (s *server) call(ctx context.Context, op string, q request) (any, error) {
	switch op {
	case "receipt":
		if _, e := asset.ParseAddress(q.ID); e != nil {
			return nil, errors.New("invalid transaction ID")
		}
		st, e := s.gw.Transaction(ctx, q.ID, 1)
		if e != nil || st.Status != "confirmed" {
			return st, e
		}
		raw, e := s.gw.Wait(ctx, q.ID, 1)
		if e != nil {
			return nil, e
		}
		receipt, e := accountclient.DecodeReceipt(raw)
		return object{"transaction": st, "receipt": receipt}, e
	case "registered":
		_, e := s.svc.FinishRegistration(ctx, q.ID, q.Credential)
		return object{"registered": e == nil}, e
	case "cancel":
		_, e := s.take(q.ID)
		return object{"cancelled": true}, e
	case "approve", "submit":
		p, e := s.take(q.ID)
		if e != nil {
			return nil, e
		}
		if op == "approve" {
			if _, e = s.svc.FinishAuthorization(ctx, q.ID, p.intent, q.Credential); e != nil {
				return nil, e
			}
			id := "signed/" + rand.Text()
			s.save(id, p)
			return object{"id": id, "message": p.intent.Payload}, nil
		}
		if len(q.ID) < 7 || q.ID[:7] != "signed/" {
			return nil, errors.New("SPC required")
		}
		w, e := wallet.New(ctx, browser{p.key, q.Signature})
		if e != nil {
			return nil, e
		}
		tx, e := w.Sign(ctx, p.platform, 1, p.tx)
		if e != nil {
			return nil, e
		}
		a, e := s.gw.Submit(ctx, tx)
		if e != nil {
			return nil, fmt.Errorf("check %s before retry: %w", tx.ID, e)
		}
		return a, nil
	}
	w, e := wallet.New(ctx, browser{key: q.Key})
	if e != nil {
		return nil, e
	}
	addr := hex.EncodeToString(w.Addr[:])
	switch op {
	case "challenge":
		id := "register/" + rand.Text()
		msg := []byte(origin + "/" + addr + "/" + id)
		s.save(id, pending{expires: time.Now().Add(time.Minute), key: q.Key, intent: passkey.Intent{Payload: msg}})
		return object{"id": id, "message": msg}, nil
	case "register":
		p, e := s.take(q.ID)
		if e != nil || p.platform != nil || !bytes.Equal(p.key, q.Key) || !ed25519.Verify(q.Key, p.intent.Payload, q.Signature) {
			return nil, errors.New("wallet proof required")
		}
		s.store.PutUser(passkey.User{ID: q.Key, Name: addr, DisplayName: addr})
		id, options, e := s.svc.BeginPaymentRegistration(ctx, q.Key, nil)
		return object{"id": id, "options": options}, e
	case "faucet":
		return s.fund(ctx, addr)
	case "balance":
		return s.gw.Account(ctx, 1, w.Addr)
	case "prepare":
		u, e := s.store.User(ctx, q.Key)
		if e != nil {
			return nil, errors.New("register a payment passkey first")
		}
		to, e := asset.ParseAddress(q.To)
		if e != nil || to == w.Addr {
			return nil, errors.New("invalid recipient")
		}
		amount, e := capasset.ParseAmount(q.Amount)
		if e != nil || amount.IsZero() {
			return nil, errors.New("invalid amount")
		}
		platform, e := s.gw.Platform(ctx)
		if e != nil {
			return nil, e
		}
		if platform.ShardCount != 1 || platform.ChainID(1) == "" {
			return nil, errors.New("expected C1 root")
		}
		state, e := s.gw.Account(ctx, 1, w.Addr)
		if e != nil {
			return nil, e
		}
		tx := w.Transfer(to, amount, capasset.Amount{}, state.Nonce+1, nil)
		tx.MaxFee, e = wallet.Quote(platform, 1, tx)
		if e != nil {
			return nil, e
		}
		total, e := amount.Add(tx.MaxFee)
		if e != nil || state.Balance.Less(total) {
			return nil, errors.New("insufficient balance including fee")
		}
		tx.PublicKey = q.Key
		tx.Shard = account.ShardID(1)
		payload, e := tx.SigningPayload()
		if e != nil {
			return nil, e
		}
		chain := platform.ChainID(1)
		msg, e := frame(account.Domain(chain), payload)
		if e != nil {
			return nil, e
		}
		intent := passkey.Intent{ChainID: fmt.Sprintf("%x", chain), Account: addr, Payload: msg, Payment: &passkey.PaymentDisplay{PayeeName: q.To, Currency: "GCK", Value: amount.String(), InstrumentName: "C1 test units · fee " + tx.MaxFee.String(), InstrumentIcon: origin + "/icon.png"}}
		id, r, e := s.svc.BeginPaymentConfirmation(ctx, u, intent)
		if e != nil {
			return nil, e
		}
		s.save(id, pending{time.Now().Add(2 * time.Minute), q.Key, intent, platform, tx})
		return object{"id": id, "payment": r, "fee": tx.MaxFee.String(), "nonce": fmt.Sprint(tx.Nonce), "chain": intent.ChainID}, nil
	}
	return nil, errors.New("unknown action")
}
func (s *server) fund(ctx context.Context, addr string) (any, error) {
	script := os.Getenv("C1_SCRIPT")
	if script == "" {
		return nil, errors.New("C1_SCRIPT required")
	}
	s.mu.Lock()
	now := time.Now()
	if now.Before(s.next) || now.Before(s.claims[addr]) {
		s.mu.Unlock()
		return nil, errors.New("rate limited: 10s global, 60s per address")
	}
	s.next = now.Add(10 * time.Second)
	s.claims[addr] = now.Add(time.Minute)
	s.mu.Unlock()
	out, e := exec.CommandContext(ctx, "bash", script, "wallet", "transfer", "--key", "account-000", "--shard", "1", "--to", addr, "--amount", "10000").Output()
	if e != nil {
		return nil, fmt.Errorf("faucet CLI: %w", e)
	}
	var result struct{ Admission gateway.Admission }
	if json.Unmarshal(out, &result) != nil || result.Admission.ID == "" {
		return nil, errors.New("check balance before retry")
	}
	return result.Admission, nil
}
func iconPNG() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 32, 32))
	for y := range 32 {
		for x := range 32 {
			img.Set(x, y, color.RGBA{0x1f, 0x6f, 0xeb, 0xff})
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}
func newServer() *server {
	store := passkey.NewMemStore()
	svc, e := passkey.New(passkey.Config{RPID: "localhost", RPDisplayName: "C1 Local", RPOrigins: []string{origin}}, store)
	if e != nil {
		panic(e)
	}
	url := "http://127.0.0.1:31880"
	if os.Getenv("C1_DRILL") == "1" {
		url = "http://127.0.0.1:33880"
	}
	return &server{gw: &gateway.Gateway{BaseURL: url, HTTP: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, store: store, svc: svc, requests: make(map[string]pending), claims: make(map[string]time.Time)}
}
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	if r.Host != "localhost:18705" {
		http.Error(w, "host", 421)
		return
	}
	if r.Method == "GET" {
		if r.URL.Path == "/icon.png" {
			w.Header().Set("Content-Type", "image/png")
			w.Write(iconPNG())
			return
		}
		http.FileServer(http.FS(files)).ServeHTTP(w, r)
		return
	}
	if r.Method != "POST" || r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "origin or type", 403)
		return
	}
	var q request
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&q) != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	out, e := s.call(ctx, r.URL.Path[1:], q)
	if e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}
func main() {
	srv := http.Server{Addr: "127.0.0.1:18705", Handler: newServer(), ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second}
	log.Print(origin)
	log.Fatal(srv.ListenAndServe())
}
