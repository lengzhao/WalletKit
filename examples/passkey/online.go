package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	keycap "github.com/lengzhao/GoChainKit/cap/keystore"
	"github.com/lengzhao/GoChainKit/keystore"
	"github.com/lengzhao/GoChainKit/keystore/secret"
	kssigner "github.com/lengzhao/GoChainKit/keystore/signer"
	"github.com/lengzhao/WalletKit/chains/gochainkit"
)

// onlineConfig only refers to an encrypted local test key. Passwords are read
// through the existing secret source; they never appear in this file or APIs.
type onlineConfig struct {
	Gateway     string `json:"gateway"`
	Keystore    string `json:"keystore"`
	Key         string `json:"key"`
	PasswordEnv string `json:"passwordEnv"`
}

func readOnlineConfig(path string) (*onlineConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var c onlineConfig
	d := json.NewDecoder(io.LimitReader(f, 64<<10))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return nil, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errors.New("config must contain exactly one JSON object")
	}
	return &c, nil
}

func (c *onlineConfig) connect(ctx context.Context) (*gochainkit.Gateway, *gochainkit.Platform, *kssigner.Signer, error) {
	u, err := url.Parse(c.Gateway)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, nil, nil, errors.New("gateway must be a loopback http origin")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, nil, nil, errors.New("gateway must use localhost or a loopback IP")
	}
	if c.Keystore == "" || c.Key == "" || c.PasswordEnv == "" {
		return nil, nil, nil, errors.New("keystore, key and passwordEnv are required")
	}
	// Redirects could leave loopback. The gateway has no redirect endpoints.
	gw := &gochainkit.Gateway{Base: strings.TrimRight(c.Gateway, "/"), HTTP: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	p, err := gw.Platform(ctx)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("connect gateway: %w", err)
	}
	src, err := secret.NewEnvironment(secret.Config{Environment: c.PasswordEnv}, struct{}{})
	if err != nil {
		return nil, nil, nil, err
	}
	store, err := keystore.NewEncryptedFile(keystore.FileConfig{Directory: c.Keystore}, src)
	if err != nil {
		return nil, nil, nil, err
	}
	signer, err := kssigner.New(kssigner.Config{KeyID: keycap.ID(c.Key)}, kssigner.Deps{Store: store})
	return gw, p, signer, err
}

type upstreamError struct{ err error }

func (e *upstreamError) Error() string { return e.err.Error() }
func remoteError(op string, s uint32, err error) error {
	return &upstreamError{fmt.Errorf("%s on shard %d: node unavailable or request failed: %w", op, s, err)}
}

func (s *server) queryShard(r *http.Request) (uint32, error) {
	n, err := strconv.ParseUint(r.URL.Query().Get("shard"), 10, 32)
	if err != nil || n >= uint64(len(s.p.Shards)) {
		return 0, errors.New("explicit valid shard is required")
	}
	return uint32(n), nil
}
func (s *server) accountState(w http.ResponseWriter, r *http.Request) {
	shard, err := s.queryShard(r)
	if err != nil {
		fail(w, err)
		return
	}
	if s.gateway == nil {
		fail(w, errors.New("offline drill has no node account state"))
		return
	}
	addr, _ := gochainkit.ParseAddress(s.account.Address)
	st, err := s.gateway.Account(r.Context(), shard, addr)
	if err != nil {
		fail(w, remoteError("account query", shard, err))
		return
	}
	if st.Address != s.account.Address {
		fail(w, remoteError("account query", shard, errors.New("response account mismatch")))
		return
	}
	reply(w, st)
}
func (s *server) transactionState(w http.ResponseWriter, r *http.Request) {
	shard, err := s.queryShard(r)
	if err != nil {
		fail(w, err)
		return
	}
	id := r.URL.Query().Get("id")
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 32 {
		fail(w, errors.New("transaction id must be 64 hex characters"))
		return
	}
	if s.gateway == nil {
		fail(w, errors.New("offline drill has no transaction status"))
		return
	}
	st, err := s.gateway.Transaction(r.Context(), id, shard)
	if err != nil {
		fail(w, remoteError("transaction query", shard, err))
		return
	}
	if st.ID != id {
		fail(w, remoteError("transaction query", shard, errors.New("transaction id mismatch")))
		return
	}
	out := map[string]any{"shard": shard, "transaction": st}
	if st.Status == "confirmed" {
		receipt, err := s.gateway.Receipt(r.Context(), id, shard)
		if err != nil {
			fail(w, remoteError("receipt query", shard, err))
			return
		}
		if receipt.ID != id || receipt.BlockID == "" || receipt.BlockID != st.BlockID {
			fail(w, remoteError("receipt query", shard, errors.New("receipt does not match confirmed transaction")))
			return
		}
		out["receipt"] = receipt
	}
	reply(w, out)
}

// prepareOnline never mutates the server's platform. Each ceremony uses its
// own current fee table and its own explicit executing-shard nonce.
func (s *server) prepareOnline(ctx context.Context, req txRequest) (gochainkit.Tx, *gochainkit.Platform, error) {
	p, err := s.gateway.Platform(ctx)
	if err != nil {
		return gochainkit.Tx{}, nil, remoteError("platform/fee query", req.Shard, err)
	}
	if p.ChainID() != s.p.ChainID() || len(p.Shards) != len(s.p.Shards) {
		return gochainkit.Tx{}, nil, errors.New("gateway platform changed; restart wallet with intended network")
	}
	for i := range p.Shards {
		if p.Shards[i].Chain != s.p.Shards[i].Chain || p.Shards[i].Network != s.p.Shards[i].Network {
			return gochainkit.Tx{}, nil, errors.New("gateway chain changed; restart wallet with intended network")
		}
	}
	t, err := makeTx(p, req)
	if err != nil {
		return t, nil, err
	}
	addr, _ := gochainkit.ParseAddress(s.account.Address)
	st, err := s.gateway.Account(ctx, req.Shard, addr)
	if err != nil {
		return t, nil, remoteError("prepare account query", req.Shard, err)
	}
	if st.Address != s.account.Address {
		return t, nil, errors.New("node response account mismatch")
	}
	if st.Nonce == math.MaxUint64 {
		return t, nil, errors.New("account nonce exhausted")
	}
	t.Nonce = st.Nonce + 1
	if t.Amount > st.Balance || t.Fee > st.Balance-t.Amount {
		return t, nil, errors.New("insufficient balance for amount and fee on executing shard")
	}
	return t, p, nil
}

// Results live for the same bounded retention period as ceremonies. Maps are
// replaced, never mutated once published, so concurrent recovery is safe.
func (s *server) saveResult(id string, result map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.pending[id]; ok {
		c.result = result
		s.pending[id] = c
	}
}
func (s *server) operationState(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	c, ok := s.pending[r.URL.Query().Get("ceremony")]
	s.mu.Unlock()
	if !ok || time.Since(c.created) > ceremonyRetention {
		http.Error(w, `{"error":"operation not found or expired"}`, http.StatusNotFound)
		return
	}
	if c.result == nil {
		reply(w, map[string]any{"status": "awaiting authorization or not submitted", "submissionUnknown": true})
		return
	}
	reply(w, c.result)
}
