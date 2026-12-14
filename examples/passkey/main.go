// Command passkey is a local demo for real-device passkey drills: register,
// authorize a transaction, sign it with a guarded key, and observe that
// tampering, replay, wrong origins and revoked passkeys are rejected.
//
//	go run ./examples/passkey                      # http://localhost:8080
//	go run ./examples/passkey -rpid demo.example.com -origin https://demo.example.com
//
// Phones need HTTPS on a real domain; put the demo behind a TLS tunnel and pass
// its host as -rpid and its URL as -origin. Keys live in memory only.
package main

import (
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/passkey"
	"github.com/lengzhao/WalletKit/signer/ed25519mem"
)

//go:embed index.html
var page []byte

type account = walletkit.Account[ed25519.PublicKey]

type transfer struct {
	To     string `json:"to"`
	Amount uint64 `json:"amount"`
	Nonce  uint64 `json:"nonce"`
}

type demoChain struct{}

func (demoChain) SigningBytes(a account, t transfer) ([]byte, error) {
	if t.To == "" || t.Amount == 0 {
		return nil, errors.New("recipient and amount are required")
	}
	return json.Marshal(struct {
		Domain, ChainID, From string
		Transfer              transfer
	}{"walletkit/demo/transfer/v1", a.ChainID, a.Address, t})
}

func (d demoChain) Verify(a account, t transfer, p []byte) error {
	b, err := d.SigningBytes(a, t)
	if err != nil {
		return err
	}
	return ed25519mem.Verify(a.Key, b, p)
}

type server struct {
	svc     *passkey.Service
	store   *passkey.MemStore
	signer  *ed25519mem.Signer
	account account
	userID  []byte

	mu       sync.Mutex
	nonce    uint64
	pending  map[string]transfer // authorization ceremony -> transaction
	purpose  map[string]string   // authorization ceremony -> "tx" | "add-passkey"
	approval *passkey.Authorization
}

func main() {
	addr := flag.String("addr", "localhost:8080", "listen address")
	rpID := flag.String("rpid", "localhost", "WebAuthn relying party ID")
	origin := flag.String("origin", "http://localhost:8080", "allowed browser origin")
	flag.Parse()

	h, err := newServer(*rpID, *origin)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("WalletKit passkey demo on http://%s (rpID=%s origin=%s)", *addr, *rpID, *origin)
	srv := &http.Server{Addr: *addr, Handler: logRequests(h), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func newServer(rpID, origin string) (http.Handler, error) {
	store := passkey.NewMemStore()
	svc, err := passkey.New(passkey.Config{RPID: rpID, RPDisplayName: "WalletKit demo", RPOrigins: []string{origin}}, store)
	if err != nil {
		return nil, err
	}
	signer, pub, err := ed25519mem.New()
	if err != nil {
		return nil, err
	}
	s := &server{
		svc: svc, store: store, signer: signer, userID: []byte("demo-user"),
		account: account{ChainID: "demo-1", Address: hex.EncodeToString(pub), Key: pub},
		pending: map[string]transfer{}, purpose: map[string]string{},
	}
	store.PutUser(passkey.User{ID: s.userID, Name: "demo", DisplayName: "WalletKit demo user"})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	mux.HandleFunc("GET /api/state", s.state)
	mux.HandleFunc("POST /api/register/begin", s.registerBegin)
	mux.HandleFunc("POST /api/register/finish", s.registerFinish)
	mux.HandleFunc("POST /api/authorize/begin", s.authorizeBegin)
	mux.HandleFunc("POST /api/authorize/finish", s.authorizeFinish)
	mux.HandleFunc("POST /api/revoke", s.revoke)
	return mux, nil
}

func (s *server) user(ctx context.Context) *passkey.User {
	u, _ := s.store.User(ctx, s.userID)
	return u
}

func (s *server) state(w http.ResponseWriter, r *http.Request) {
	type cred struct {
		ID        string `json:"id"`
		SignCount uint32 `json:"signCount"`
		Backup    bool   `json:"backupEligible"`
	}
	var creds []cred
	for _, c := range s.user(r.Context()).Credentials {
		creds = append(creds, cred{base64.RawURLEncoding.EncodeToString(c.ID), c.Authenticator.SignCount, c.Flags.BackupEligible})
	}
	reply(w, map[string]any{"account": s.account.Address, "chain": s.account.ChainID, "credentials": creds})
}

func (s *server) registerBegin(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	approval := s.approval
	s.approval = nil
	s.mu.Unlock()
	id, opts, err := s.svc.BeginRegistration(r.Context(), s.user(r.Context()), approval)
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, map[string]any{"ceremony": id, "options": opts})
}

func (s *server) registerFinish(w http.ResponseWriter, r *http.Request) {
	body, err := passkey.ResponseBody(r)
	if err != nil {
		fail(w, err)
		return
	}
	cred, err := s.svc.FinishRegistration(r.Context(), r.URL.Query().Get("ceremony"), body)
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, map[string]any{"registered": base64.RawURLEncoding.EncodeToString(cred.ID)})
}

func (s *server) intent(t transfer) (passkey.Intent, error) {
	b, err := demoChain{}.SigningBytes(s.account, t)
	if err != nil {
		return passkey.Intent{}, err
	}
	return passkey.Intent{ChainID: s.account.ChainID, Account: s.account.Address, Payload: b,
		Summary: fmt.Sprintf("Send %d to %s on %s (nonce %d)", t.Amount, t.To, s.account.ChainID, t.Nonce)}, nil
}

// authorizeBegin starts either a transaction approval or an "add passkey" approval.
func (s *server) authorizeBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Purpose string `json:"purpose"`
		To      string `json:"to"`
		Amount  uint64 `json:"amount"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		fail(w, err)
		return
	}
	var (
		intent passkey.Intent
		tx     transfer
		err    error
	)
	if req.Purpose == "add-passkey" {
		intent = passkey.RegistrationIntent(s.userID)
	} else {
		s.mu.Lock()
		s.nonce++
		tx = transfer{To: req.To, Amount: req.Amount, Nonce: s.nonce}
		s.mu.Unlock()
		if intent, err = s.intent(tx); err != nil {
			fail(w, err)
			return
		}
	}
	id, opts, err := s.svc.BeginAuthorization(r.Context(), s.user(r.Context()), intent)
	if err != nil {
		fail(w, err)
		return
	}
	s.mu.Lock()
	s.pending[id], s.purpose[id] = tx, req.Purpose
	s.mu.Unlock()
	reply(w, map[string]any{"ceremony": id, "options": opts, "summary": intent.Summary})
}

// authorizeFinish verifies the assertion. With tamper=1 the server changes the
// amount after approval to demonstrate that the authorization does not carry over.
func (s *server) authorizeFinish(w http.ResponseWriter, r *http.Request) {
	body, err := passkey.ResponseBody(r)
	if err != nil {
		fail(w, err)
		return
	}
	id := r.URL.Query().Get("ceremony")
	s.mu.Lock()
	tx, purpose := s.pending[id], s.purpose[id]
	// Entries stay so a replayed request reaches FinishAuthorization and is
	// rejected there; a production server would expire them with the ceremony.
	s.mu.Unlock()

	var intent passkey.Intent
	if purpose == "add-passkey" {
		intent = passkey.RegistrationIntent(s.userID)
	} else {
		if r.URL.Query().Get("tamper") == "1" {
			tx.Amount *= 100
		}
		if intent, err = s.intent(tx); err != nil {
			fail(w, err)
			return
		}
	}
	auth, err := s.svc.FinishAuthorization(r.Context(), id, intent, body)
	if err != nil {
		fail(w, err)
		return
	}
	if purpose == "add-passkey" {
		s.mu.Lock()
		s.approval = auth
		s.mu.Unlock()
		reply(w, map[string]any{"approved": "add-passkey", "next": "register the new passkey now"})
		return
	}
	sig, err := walletkit.Sign(r.Context(), demoChain{}, s.account, tx, passkey.Guard(s.signer, auth))
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, map[string]any{
		"signed": intent.Summary, "credential": base64.RawURLEncoding.EncodeToString(auth.CredentialID),
		"payloadSHA256": hex.EncodeToString(auth.PayloadHash[:]), "signature": hex.EncodeToString(sig),
	})
}

func (s *server) revoke(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		fail(w, err)
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(req.ID)
	if err == nil {
		err = s.svc.Revoke(r.Context(), s.userID, id)
	}
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, map[string]any{"revoked": req.ID})
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	code := http.StatusBadRequest
	if errors.Is(err, walletkit.ErrUnauthorized) || errors.Is(err, walletkit.ErrInvalidProof) {
		code = http.StatusForbidden
	}
	log.Printf("rejected: %v", err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s", r.Method, r.URL.Path)
		h.ServeHTTP(w, r)
	})
}
