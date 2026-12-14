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
	"mime"
	"net"
	"net/http"
	"net/url"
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
	pending  map[string]ceremony // authorization ceremony -> what it approves
	approval *passkey.Authorization
}

// ceremony is what an open authorization ceremony approves. Entries outlive
// the ceremony briefly so a replayed request reaches FinishAuthorization and
// is rejected there, then they are swept.
type ceremony struct {
	purpose    string // "tx" | "add-passkey" | "revoke"
	tx         transfer
	credential []byte // for "revoke"
	created    time.Time
}

const (
	ceremonyRetention = 10 * time.Minute
	maxCeremonies     = 1000
)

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
	srv := &http.Server{Addr: *addr, Handler: logRequests(h), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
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
		pending: map[string]ceremony{},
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
	return sameOrigin(origin, mux)
}

// sameOrigin rejects cross-site and DNS-rebinding requests: POSTs must be
// JSON from the configured origin, and Host must match it. The demo has a
// single user and no login; a real service also needs per-user sessions.
func sameOrigin(origin string, next http.Handler) (http.Handler, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid origin %q", origin)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Allow loopback names too: tunnels may forward with a local Host.
		if h := hostOnly(r.Host); r.Host != u.Host && h != "localhost" && h != "127.0.0.1" && h != "::1" {
			http.Error(w, "unexpected Host", http.StatusMisdirectedRequest)
			return
		}
		if r.Method == http.MethodPost {
			if o := r.Header.Get("Origin"); o != "" && o != origin {
				http.Error(w, "cross-origin request", http.StatusForbidden)
				return
			}
			if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
				http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
				return
			}
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	}), nil
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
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
	id, opts, err := s.svc.BeginRegistration(r.Context(), s.userID, approval)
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

// authorizeBegin starts a transaction, "add passkey" or "revoke passkey" approval.
func (s *server) authorizeBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Purpose    string `json:"purpose"`
		To         string `json:"to"`
		Amount     uint64 `json:"amount"`
		Credential string `json:"credential"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		fail(w, err)
		return
	}
	c := ceremony{purpose: req.Purpose, created: time.Now()}
	switch req.Purpose {
	case "add-passkey", "revoke":
	case "tx":
		s.mu.Lock()
		s.nonce++
		c.tx = transfer{To: req.To, Amount: req.Amount, Nonce: s.nonce}
		s.mu.Unlock()
	default:
		fail(w, fmt.Errorf("unknown purpose %q", req.Purpose))
		return
	}
	if req.Purpose == "revoke" {
		var err error
		if c.credential, err = base64.RawURLEncoding.DecodeString(req.Credential); err != nil || len(c.credential) == 0 {
			fail(w, errors.New("credential id required"))
			return
		}
	}
	intent, err := s.intentFor(c, false)
	if err != nil {
		fail(w, err)
		return
	}
	id, opts, err := s.svc.BeginAuthorization(r.Context(), s.user(r.Context()), intent)
	if err != nil {
		fail(w, err)
		return
	}
	s.mu.Lock()
	for k, v := range s.pending {
		if time.Since(v.created) > ceremonyRetention {
			delete(s.pending, k)
		}
	}
	full := len(s.pending) >= maxCeremonies
	if !full {
		s.pending[id] = c
	}
	s.mu.Unlock()
	if full {
		fail(w, errors.New("too many open ceremonies"))
		return
	}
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
	c, ok := s.pending[id]
	s.mu.Unlock()
	if !ok {
		fail(w, fmt.Errorf("%w: unknown or used ceremony", walletkit.ErrUnauthorized))
		return
	}
	intent, err := s.intentFor(c, r.URL.Query().Get("tamper") == "1")
	if err != nil {
		fail(w, err)
		return
	}
	auth, err := s.svc.FinishAuthorization(r.Context(), id, intent, body)
	if err != nil {
		fail(w, err)
		return
	}
	tx := c.tx
	switch c.purpose {
	case "revoke":
		if err := s.svc.Revoke(r.Context(), s.userID, c.credential, auth); err != nil {
			fail(w, err)
			return
		}
		reply(w, map[string]any{"revoked": base64.RawURLEncoding.EncodeToString(c.credential)})
		return
	case "add-passkey":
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

// intentFor rebuilds what c approves. With tamper the amount is changed, to
// show that an approval does not carry over to a different transaction.
func (s *server) intentFor(c ceremony, tamper bool) (passkey.Intent, error) {
	switch c.purpose {
	case "add-passkey":
		return passkey.RegistrationIntent(s.userID), nil
	case "revoke":
		return passkey.RevokeIntent(s.userID, c.credential), nil
	}
	tx := c.tx
	if tamper {
		tx.Amount *= 100
	}
	return s.intent(tx)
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
