// Command unisat serves a signet demo: UniSat signs a PSBT built by Go, Go
// verifies every signature against the account key, then UniSat broadcasts it
// and Go polls mempool.space for the confirmation.
//
//	go run ./examples/unisat            # http://localhost:8082
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/bitcoin"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil/psbt"
)

//go:embed index.html
var page []byte

func main() {
	addr := flag.String("addr", "localhost:8082", "listen address")
	api := flag.String("api", bitcoin.SignetAPI, "Esplora/mempool.space API base URL")
	flag.Parse()
	log.Printf("UniSat signet demo on http://%s", *addr)
	log.Fatal(http.ListenAndServe(*addr, newServer(&bitcoin.Client{BaseURL: *api})))
}

const (
	maxInputs  = 20  // UTXOs considered per transfer (largest first)
	maxFeeRate = 100 // sat/vB cap on the explorer's recommendation
)

type pending struct {
	account bitcoin.Account
	packet  *psbt.Packet
	txid    string // set after verification
	created time.Time
}

type server struct {
	client  *bitcoin.Client
	adapter bitcoin.Adapter
	mu      sync.Mutex
	pending map[string]*pending
}

func newServer(c *bitcoin.Client) http.Handler {
	s := &server{client: c, adapter: bitcoin.Adapter{ChainID: bitcoin.Signet}, pending: map[string]*pending{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	mux.HandleFunc("POST /api/build", s.build)
	mux.HandleFunc("POST /api/verify", s.verify)
	mux.HandleFunc("POST /api/pushed", s.pushed)
	mux.HandleFunc("GET /api/status", s.status)
	return mux
}

// account accepts a P2WPKH or P2TR address only if it derives from the key.
func account(address, pubHex string) (bitcoin.Account, error) {
	b, err := hex.DecodeString(pubHex)
	if err != nil {
		return bitcoin.Account{}, errors.New("public key is not hex")
	}
	key, err := btcec.ParsePubKey(b)
	if err != nil {
		return bitcoin.Account{}, fmt.Errorf("public key: %w", err)
	}
	for _, typ := range []string{"p2wpkh", "p2tr"} {
		a, err := bitcoin.NewAccount(bitcoin.Signet, typ, key)
		if err == nil && a.Address == address {
			return a, nil
		}
	}
	return bitcoin.Account{}, errors.New("address is not a P2WPKH or P2TR address of this public key")
}

func (s *server) build(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address   string `json:"address"`
		PublicKey string `json:"publicKey"`
		To        string `json:"to"`
		Amount    int64  `json:"amount"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	a, err := account(req.Address, req.PublicKey)
	if err != nil {
		fail(w, err)
		return
	}
	all, err := s.client.UTXOs(r.Context(), a.Address)
	if err != nil {
		fail(w, err)
		return
	}
	var utxos []bitcoin.UTXO
	for _, u := range all {
		if u.Confirmed {
			utxos = append(utxos, u)
		}
	}
	if len(utxos) > maxInputs {
		sort.Slice(utxos, func(i, j int) bool { return utxos[i].Value > utxos[j].Value })
		utxos = utxos[:maxInputs]
	}
	// P2WPKH amounts must be proven by their previous transactions.
	if err := s.client.LoadPrevTxs(r.Context(), utxos); err != nil {
		fail(w, err)
		return
	}
	fees, err := s.client.Fees(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	// The explorer is not trusted to set an arbitrary fee.
	rate := min(max(fees.HalfHour, 1), maxFeeRate)
	p, err := bitcoin.BuildTransfer(a, utxos, bitcoin.Transfer{To: req.To, Amount: req.Amount, FeeRate: rate})
	if err != nil {
		fail(w, err)
		return
	}
	if _, err := s.adapter.SigningBytes(a, p); err != nil {
		fail(w, err)
		return
	}
	fee, _ := bitcoin.Fee(p)
	var buf bytes.Buffer
	if err := p.Serialize(&buf); err != nil {
		fail(w, err)
		return
	}
	id := rand.Text()
	s.mu.Lock()
	for k, v := range s.pending {
		if time.Since(v.created) > time.Hour {
			delete(s.pending, k)
		}
	}
	s.pending[id] = &pending{account: a, packet: p, created: time.Now()}
	s.mu.Unlock()
	reply(w, map[string]any{
		"id":      id,
		"psbt":    hex.EncodeToString(buf.Bytes()),
		"summary": fmt.Sprintf("Send %d sat to %s, fee %d sat, %d input(s)", req.Amount, req.To, fee, len(p.Inputs)),
	})
}

func (s *server) get(id string) (*pending, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending[id]
	if p == nil {
		return nil, errors.New("unknown or expired request")
	}
	return p, nil
}

// verify receives either the PSBT signed by UniSat or the wallet's error.
func (s *server) verify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID         string `json:"id"`
		SignedPSBT string `json:"signedPsbt"`
		Error      *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	p, err := s.get(req.ID)
	if err != nil {
		fail(w, err)
		return
	}
	if req.Error != nil {
		fail(w, bitcoin.WalletError(req.Error.Code, req.Error.Message))
		return
	}
	raw, err := hex.DecodeString(req.SignedPSBT)
	if err != nil {
		fail(w, errors.New("signed PSBT is not hex"))
		return
	}
	signed, err := psbt.NewFromRawBytes(bytes.NewReader(raw), false)
	if err != nil {
		fail(w, fmt.Errorf("signed PSBT: %w", err))
		return
	}
	sigs, err := bitcoin.SignaturesFromPSBT(p.account, p.packet, signed)
	if err != nil {
		fail(w, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err))
		return
	}
	tx, err := bitcoin.Finalize(s.adapter, p.account, p.packet, sigs)
	if err != nil {
		fail(w, err)
		return
	}
	s.mu.Lock()
	p.txid = tx.TxHash().String()
	s.mu.Unlock()
	reply(w, map[string]string{"txid": p.txid})
}

// pushed checks that the txid UniSat broadcast is the verified transaction.
func (s *server) pushed(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID   string `json:"id"`
		TxID string `json:"txid"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	p, err := s.get(req.ID)
	if err != nil {
		fail(w, err)
		return
	}
	s.mu.Lock()
	want := p.txid
	s.mu.Unlock()
	if want == "" || req.TxID != want {
		fail(w, fmt.Errorf("%w: wallet broadcast %q, verified %q", walletkit.ErrInvalidProof, req.TxID, want))
		return
	}
	reply(w, map[string]string{"txid": want, "explorer": "https://mempool.space/signet/tx/" + want})
}

func (s *server) status(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	st, err := s.client.TxStatus(ctx, r.URL.Query().Get("txid"))
	if errors.Is(err, bitcoin.ErrNotFound) {
		reply(w, map[string]any{"seen": false})
		return
	}
	if err != nil {
		fail(w, err)
		return
	}
	reply(w, map[string]any{"seen": true, "confirmed": st.Confirmed, "blockHeight": st.BlockHeight})
}

func decode(r *http.Request, v any) error {
	d := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	kind, code := "error", http.StatusBadRequest
	switch {
	case errors.Is(err, walletkit.ErrRejected):
		kind, code = "rejected", http.StatusConflict
	case errors.Is(err, walletkit.ErrInvalidProof):
		kind, code = "invalid_proof", http.StatusUnprocessableEntity
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"kind": kind, "error": err.Error()})
}
