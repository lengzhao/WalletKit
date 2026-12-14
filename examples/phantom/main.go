// Command phantom is a browser demo for Phantom on Solana devnet. The Go
// server builds the transfer, Phantom signs it (signTransaction, not
// signAndSend), and the server verifies the returned transaction before it
// broadcasts through devnet RPC. signMessage is verified the same way.
//
// In Phantom enable Settings → Developer Settings → Testnet Mode and pick
// Solana Devnet; fund the account at https://faucet.solana.com.
//
//	go run ./examples/phantom   # then open http://localhost:8081
package main

import (
	"context"
	"crypto/rand"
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
	"github.com/lengzhao/WalletKit/chains/solana"
)

//go:embed index.html
var page []byte

// maxLamports caps demo transfers at 0.1 SOL.
const maxLamports = 100_000_000

func main() {
	addr := flag.String("addr", "localhost:8081", "listen address")
	rpc := flag.String("rpc", solana.DevnetRPC, "devnet JSON-RPC endpoint")
	flag.Parse()

	h, err := newServer(context.Background(), solana.NewClient(*rpc))
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("WalletKit Phantom demo on http://%s (rpc %s)", *addr, *rpc)
	srv := &http.Server{Addr: *addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

type pendingTx struct {
	account solana.Account
	message *solana.Message
}

type pendingText struct {
	account solana.Account
	text    string
}

type server struct {
	rpc  *solana.Client
	tx   solana.Adapter
	text solana.TextAdapter

	mu    sync.Mutex
	txs   map[string]pendingTx
	texts map[string]pendingText
}

func newServer(ctx context.Context, rpc *solana.Client) (http.Handler, error) {
	id, err := rpc.ChainID(ctx)
	if err != nil {
		return nil, err
	}
	if id != solana.Devnet {
		return nil, fmt.Errorf("RPC endpoint is %s, this demo only runs on devnet", id)
	}
	s := &server{
		rpc: rpc, tx: solana.Adapter{ChainID: solana.Devnet}, text: solana.TextAdapter{ChainID: solana.Devnet},
		txs: map[string]pendingTx{}, texts: map[string]pendingText{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	mux.HandleFunc("POST /api/transfer/prepare", s.prepareTransfer)
	mux.HandleFunc("POST /api/transfer/submit", s.submitTransfer)
	mux.HandleFunc("GET /api/transfer/status", s.status)
	mux.HandleFunc("POST /api/message/prepare", s.prepareMessage)
	mux.HandleFunc("POST /api/message/verify", s.verifyMessage)
	return mux, nil
}

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func account(address string) (solana.Account, error) {
	k, err := solana.ParsePublicKey(address)
	return solana.NewAccount(solana.Devnet, k), err
}

func (s *server) prepareTransfer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address  string `json:"address"`
		To       string `json:"to"`
		Lamports uint64 `json:"lamports"`
		Version  string `json:"version"`
	}
	if !decode(w, r, &req) {
		return
	}
	acc, err := account(req.Address)
	if err != nil {
		fail(w, err)
		return
	}
	to, err := solana.ParsePublicKey(req.To)
	if err != nil {
		fail(w, err)
		return
	}
	if req.Lamports == 0 || req.Lamports > maxLamports {
		fail(w, fmt.Errorf("lamports must be between 1 and %d", maxLamports))
		return
	}
	version := solana.Legacy
	if req.Version == "v0" {
		version = solana.V0
	}
	bh, _, err := s.rpc.LatestBlockhash(r.Context(), solana.Confirmed)
	if err != nil {
		fail(w, err)
		return
	}
	m, err := solana.NewMessage(version, acc.Key, bh, []solana.Instruction{solana.Transfer(acc.Key, to, req.Lamports)})
	if err != nil {
		fail(w, err)
		return
	}
	if _, err := s.tx.SigningBytes(acc, m); err != nil {
		fail(w, err)
		return
	}
	raw, err := solana.NewTransaction(m).Marshal()
	if err != nil {
		fail(w, err)
		return
	}
	id := newID()
	s.mu.Lock()
	s.txs[id] = pendingTx{acc, m}
	s.mu.Unlock()
	reply(w, map[string]any{
		"id": id, "chain": solana.Devnet, "transaction": base64.StdEncoding.EncodeToString(raw),
		"summary": fmt.Sprintf("Send %d lamports from %s to %s (%v, blockhash %s)", req.Lamports, acc.Address, to, version, bh),
	})
}

// walletResult is what the page posts back: either the wallet output or the
// error the wallet raised.
type walletResult struct {
	ID     string `json:"id"`
	Signed string `json:"signed"`    // base64 signed transaction or signature
	Bytes  string `json:"signedMsg"` // base64 signedMessage (signMessage only)
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (s *server) submitTransfer(w http.ResponseWriter, r *http.Request) {
	var req walletResult
	if !decode(w, r, &req) {
		return
	}
	s.mu.Lock()
	p, ok := s.txs[req.ID]
	delete(s.txs, req.ID) // one wallet answer per prepared transaction
	s.mu.Unlock()
	if !ok {
		fail(w, errors.New("unknown or already used transaction id"))
		return
	}
	if req.Error != nil {
		fail(w, solana.WalletError(req.Error.Code, req.Error.Message))
		return
	}
	signed, err := base64.StdEncoding.DecodeString(req.Signed)
	if err != nil {
		fail(w, err)
		return
	}
	tx, err := s.tx.VerifySigned(p.account, p.message, signed)
	if err != nil {
		fail(w, err)
		return
	}
	sig, err := s.rpc.Send(r.Context(), tx)
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, map[string]any{"signature": sig.String(), "explorer": "https://explorer.solana.com/tx/" + sig.String() + "?cluster=devnet"})
}

func (s *server) status(w http.ResponseWriter, r *http.Request) {
	sig, err := solana.ParseSignature(r.URL.Query().Get("signature"))
	if err != nil {
		fail(w, err)
		return
	}
	st, err := s.rpc.Status(r.Context(), sig)
	if err != nil {
		fail(w, err)
		return
	}
	if st == nil {
		reply(w, map[string]any{"status": "pending"})
		return
	}
	if st.Err != nil {
		reply(w, map[string]any{"status": "failed", "error": st.Err, "slot": st.Slot})
		return
	}
	reply(w, map[string]any{"status": st.ConfirmationStatus, "slot": st.Slot})
}

func (s *server) prepareMessage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address string `json:"address"`
	}
	if !decode(w, r, &req) {
		return
	}
	acc, err := account(req.Address)
	if err != nil {
		fail(w, err)
		return
	}
	id := newID()
	text := fmt.Sprintf("WalletKit Phantom demo wants you to sign in.\nAccount: %s\nChain: %s\nNonce: %s\nIssued: %s",
		acc.Address, acc.ChainID, id, time.Now().UTC().Format(time.RFC3339))
	s.mu.Lock()
	s.texts[id] = pendingText{acc, text}
	s.mu.Unlock()
	reply(w, map[string]any{"id": id, "message": text})
}

func (s *server) verifyMessage(w http.ResponseWriter, r *http.Request) {
	var req walletResult
	if !decode(w, r, &req) {
		return
	}
	s.mu.Lock()
	p, ok := s.texts[req.ID]
	delete(s.texts, req.ID)
	s.mu.Unlock()
	if !ok {
		fail(w, errors.New("unknown or already used message id"))
		return
	}
	if req.Error != nil {
		fail(w, solana.WalletError(req.Error.Code, req.Error.Message))
		return
	}
	sig, err1 := base64.StdEncoding.DecodeString(req.Signed)
	msg, err2 := base64.StdEncoding.DecodeString(req.Bytes)
	if err := errors.Join(err1, err2); err != nil {
		fail(w, err)
		return
	}
	// Wallet Standard reports the bytes it actually signed; they must be ours.
	if string(msg) != p.text {
		fail(w, fmt.Errorf("%w: wallet signed different bytes", walletkit.ErrInvalidProof))
		return
	}
	if err := s.text.Verify(p.account, p.text, sig); err != nil {
		fail(w, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err))
		return
	}
	reply(w, map[string]any{"verified": p.account.Address})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(v); err != nil {
		fail(w, err)
		return false
	}
	return true
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	code := http.StatusBadRequest
	switch {
	case errors.Is(err, walletkit.ErrRejected):
		code = http.StatusConflict
	case errors.Is(err, walletkit.ErrInvalidProof), errors.Is(err, walletkit.ErrUnauthorized):
		code = http.StatusForbidden
	}
	log.Printf("rejected (%d): %v", code, err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]any{"error": err.Error(), "rejected": errors.Is(err, walletkit.ErrRejected)})
}
