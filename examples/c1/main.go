package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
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
	"strings"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	capasset "github.com/lengzhao/GoChainKit/cap/asset"
	query "github.com/lengzhao/GoChainKit/cap/query/account"
	accountclient "github.com/lengzhao/GoChainKit/client/account"
	"github.com/lengzhao/GoChainKit/client/gateway"
	"github.com/lengzhao/GoChainKit/common/asset"
	wallet "github.com/lengzhao/GoChainKit/wallet/account"
	"github.com/lengzhao/WalletKit/passkey"
)

const origin = "http://localhost:18725"

//go:embed index.html app.mjs
var files embed.FS

type metadata struct {
	Handle, ID, COSE []byte
	BackupEligible   bool
}

func (m metadata) public() ([]byte, error) {
	var k struct {
		Type  int    `cbor:"1,keyasint"`
		Alg   int    `cbor:"3,keyasint"`
		Curve int    `cbor:"-1,keyasint"`
		X     []byte `cbor:"-2,keyasint"`
		Y     []byte `cbor:"-3,keyasint"`
	}
	if len(m.Handle) != 32 || len(m.ID) == 0 || cbor.Unmarshal(m.COSE, &k) != nil || k.Type != 2 || k.Alg != -7 || k.Curve != 1 || len(k.X) != 32 || len(k.Y) != 32 {
		return nil, errors.New("ES256 payment credential required")
	}
	pub := append(append([]byte{4}, k.X...), k.Y...)
	_, e := wallet.SPCAddress(pub)
	return pub, e
}

type pending struct {
	expires time.Time
	meta    metadata
	svc     *passkey.Service
	intent  passkey.Intent
	payment wallet.SPCPayment
}
type server struct {
	gw       *gateway.Gateway
	mu       sync.Mutex
	requests map[string]pending
	next     time.Time
	claims   map[string]time.Time
}
type object map[string]any
type request struct {
	Token          string
	Meta           metadata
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
	case "register", "login":
		// Each ceremony gets its own store. Browser metadata is untrusted until UV succeeds.
		store := passkey.NewMemStore()
		svc, e := passkey.New(passkey.Config{RPID: "localhost", RPDisplayName: "C1 Local", RPOrigins: []string{origin}}, store)
		if e != nil {
			return nil, e
		}
		m := q.Meta
		if op == "register" {
			m = metadata{Handle: make([]byte, 32)}
			rand.Read(m.Handle)
		} else if _, e = m.public(); e != nil {
			return nil, e
		}
		name := "C1 " + stringID(m.Handle)[:10]
		store.PutUser(passkey.User{ID: m.Handle, Name: name, DisplayName: name})
		p := pending{expires: time.Now().Add(3 * time.Minute), svc: svc, meta: m}
		if op == "register" {
			id, o, e := svc.BeginPaymentRegistration(ctx, m.Handle, nil)
			if e != nil {
				return nil, e
			}
			o.Response.Parameters = []protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: -7}}
			s.save(id, p)
			return object{"id": id, "options": o}, nil
		}
		c := webauthn.Credential{ID: m.ID, PublicKey: m.COSE}
		c.Flags.BackupEligible = m.BackupEligible
		if e = store.AddCredential(ctx, m.Handle, c, nil); e != nil {
			return nil, e
		}
		u, e := store.User(ctx, m.Handle)
		if e != nil {
			return nil, e
		}
		p.intent = passkey.Intent{ChainID: "C1", Account: stringID(m.ID), Payload: []byte("unlock/" + origin)}
		id, o, e := svc.BeginAuthorization(ctx, u, p.intent)
		if e != nil {
			return nil, e
		}
		s.save(id, p)
		return object{"id": id, "options": o}, nil
	case "registered", "unlock":
		p, e := s.take(q.ID)
		if e != nil || p.svc == nil {
			return nil, errors.New("invalid ceremony")
		}
		m := p.meta
		if op == "registered" {
			c, e := p.svc.FinishRegistration(ctx, q.ID, q.Credential)
			if e != nil {
				return nil, e
			}
			m.ID, m.COSE, m.BackupEligible = c.ID, c.PublicKey, c.Flags.BackupEligible
		} else if _, e = p.svc.FinishAuthorization(ctx, q.ID, p.intent, q.Credential); e != nil {
			return nil, e
		}
		pub, e := m.public()
		if e != nil {
			return nil, e
		}
		a, _ := wallet.SPCAddress(pub)
		token := "session/" + rand.Text()
		s.save(token, pending{expires: time.Now().Add(8 * time.Hour), meta: m})
		return object{"meta": m, "address": hex.EncodeToString(a[:]), "token": token}, nil
	case "cancel", "submit":
		if !strings.HasPrefix(q.ID, "pay/") {
			return nil, errors.New("invalid payment")
		}
		p, e := s.take(q.ID)
		if e != nil {
			return nil, e
		}
		if op == "cancel" {
			return object{"cancelled": true}, nil
		}
		tx, e := p.finish(q.Credential)
		if e != nil {
			return nil, e
		}
		admission, e := s.gw.Submit(ctx, tx)
		if e != nil {
			return nil, fmt.Errorf("check %s before retry: %w", tx.ID, e)
		}
		return admission, nil
	}
	s.mu.Lock()
	session, ok := s.requests[q.Token]
	s.mu.Unlock()
	if !ok || !strings.HasPrefix(q.Token, "session/") || time.Now().After(session.expires) {
		return nil, errors.New("请刷新后重新验证 Passkey")
	}
	pub, e := session.meta.public()
	if e != nil {
		return nil, e
	}
	addr, _ := wallet.SPCAddress(pub)
	switch op {
	case "faucet":
		return s.fund(ctx, hex.EncodeToString(addr[:]))
	case "balance":
		return s.gw.Account(ctx, 1, addr)
	case "prepare":
		to, e := asset.ParseAddress(q.To)
		if e != nil || to == addr {
			return nil, errors.New("invalid recipient")
		}
		amount, e := capasset.ParseCoins(q.Amount)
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
		state, e := s.gw.Account(ctx, 1, addr)
		if e != nil {
			return nil, e
		}
		nonce := state.Nonce + 1
		pay, e := wallet.PrepareSPC(platform, 1, nonce, pub, to, amount)
		if e != nil {
			return nil, e
		}
		if pay.Currency != "GCK" || pay.Value != amount.Coins() {
			return nil, errors.New("incompatible SPC display")
		}
		total, e := amount.Add(pay.Fee)
		if e != nil || state.Balance.Less(total) {
			return nil, errors.New("insufficient balance including fee")
		}
		id := "pay/" + rand.Text()
		s.save(id, pending{expires: time.Now().Add(2 * time.Minute), meta: session.meta, payment: pay})
		r := paymentRequest(pay, session.meta.ID)
		return object{"id": id, "payment": r, "fee": pay.Fee.String(), "nonce": fmt.Sprint(nonce), "chain": fmt.Sprintf("%x", platform.ChainID(1))}, nil
	}
	return nil, errors.New("unknown action")
}
func stringID(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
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
	out, e := exec.CommandContext(ctx, "bash", script, "wallet", "transfer", "--key", "account-000", "--shard", "1", "--to", addr, "--amount-gck", "10000").Output()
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
	url := "http://127.0.0.1:31900"
	return &server{gw: &gateway.Gateway{BaseURL: url, HTTP: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, requests: make(map[string]pending), claims: make(map[string]time.Time)}
}
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-src http://localhost:18727; frame-ancestors 'none'; base-uri 'none'")
	if r.Host != "localhost:18725" {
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
	srv := http.Server{Addr: "127.0.0.1:18725", Handler: newServer(), ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second}
	log.Print(origin)
	log.Fatal(srv.ListenAndServe())
}

func (p pending) finish(credential []byte) (query.Signed, error) {
	var a struct {
		ID, RawID, Type string
		Response        struct{ AuthenticatorData, ClientDataJSON, Signature protocol.URLEncodedBase64 }
	}
	if json.Unmarshal(credential, &a) != nil || a.Type != "public-key" || a.ID != stringID(p.meta.ID) || a.RawID != a.ID {
		return query.Signed{}, errors.New("wrong credential")
	}
	r := a.Response
	return p.payment.Finish(r.AuthenticatorData, r.ClientDataJSON, r.Signature)
}

func paymentRequest(pay wallet.SPCPayment, id []byte) *passkey.PaymentRequest {
	return &passkey.PaymentRequest{
		CredentialIDs: []string{stringID(id)}, Challenge: stringID(pay.Challenge),
		RPID: "localhost", PayeeName: pay.PayeeName, Timeout: 90000,
		Instrument: passkey.PaymentInstrument{DisplayName: pay.InstrumentName, Icon: pay.InstrumentIcon, IconMustBeShown: true},
		Total:      passkey.PaymentAmount{Currency: pay.Currency, Value: pay.Value},
	}
}
