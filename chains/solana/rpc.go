package solana

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// DevnetRPC is the public devnet endpoint. Its airdrop is closed; fund
// accounts at https://faucet.solana.com.
const DevnetRPC = "https://api.devnet.solana.com"

// Commitment is how settled a result must be.
type Commitment string

const (
	Processed Commitment = "processed"
	Confirmed Commitment = "confirmed"
	Finalized Commitment = "finalized"
)

func (c Commitment) rank() int {
	switch c {
	case Processed:
		return 1
	case Confirmed:
		return 2
	case Finalized:
		return 3
	}
	return 0
}

// ErrExpired means the transaction's blockhash expired before it landed, so
// it can no longer be included and is safe to rebuild and re-sign.
var ErrExpired = errors.New("solana: blockhash expired before confirmation")

// RPCError is a JSON-RPC error returned by the node.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("solana rpc %d: %s", e.Code, e.Message) }

// TxError means the transaction was processed and failed on chain. Its fee
// was still charged.
type TxError struct{ Raw json.RawMessage }

func (e *TxError) Error() string { return "solana transaction failed: " + string(e.Raw) }

// Client is a minimal JSON-RPC client. It does not retry; callers decide.
type Client struct {
	URL          string
	HTTP         *http.Client  // nil uses a client with a 30s timeout
	PollInterval time.Duration // WaitForConfirmation polling; 0 means 1s
	id           atomic.Uint64
}

// NewClient returns a client for url, e.g. DevnetRPC.
func NewClient(url string) *Client { return &Client{URL: url} }

var defaultHTTP = &http.Client{Timeout: 30 * time.Second}

func (c *Client) call(ctx context.Context, method string, params []any, out any) error {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id.Add(1), "method": method, "params": params})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := c.HTTP
	if hc == nil {
		hc = defaultHTTP
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	var reply struct {
		Result json.RawMessage `json:"result"`
		Error  *RPCError       `json:"error"`
	}
	if err := json.Unmarshal(raw, &reply); err != nil {
		return fmt.Errorf("%s: HTTP %d: %.200s", method, resp.StatusCode, raw)
	}
	if reply.Error != nil {
		return fmt.Errorf("%s: %w", method, reply.Error)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", method, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(reply.Result, out)
}

// ChainID returns the cluster's CAIP-2 ID derived from its genesis hash.
// Compare it with Adapter.ChainID before signing against this endpoint.
func (c *Client) ChainID(ctx context.Context) (string, error) {
	var genesis string
	if err := c.call(ctx, "getGenesisHash", nil, &genesis); err != nil {
		return "", err
	}
	if len(genesis) < 32 {
		return "", fmt.Errorf("bad genesis hash %q", genesis)
	}
	return "solana:" + genesis[:32], nil
}

// LatestBlockhash returns a blockhash for a new message and the last block
// height at which a transaction using it can land.
func (c *Client) LatestBlockhash(ctx context.Context, commitment Commitment) (Hash, uint64, error) {
	var r struct {
		Value struct {
			Blockhash            string `json:"blockhash"`
			LastValidBlockHeight uint64 `json:"lastValidBlockHeight"`
		} `json:"value"`
	}
	if err := c.call(ctx, "getLatestBlockhash", []any{map[string]any{"commitment": commitment}}, &r); err != nil {
		return Hash{}, 0, err
	}
	h, err := ParseHash(r.Value.Blockhash)
	return h, r.Value.LastValidBlockHeight, err
}

// IsBlockhashValid reports whether a transaction using h can still land.
func (c *Client) IsBlockhashValid(ctx context.Context, h Hash, commitment Commitment) (bool, error) {
	var r struct {
		Value bool `json:"value"`
	}
	err := c.call(ctx, "isBlockhashValid", []any{h.String(), map[string]any{"commitment": commitment}}, &r)
	return r.Value, err
}

// BlockHeight returns the current block height.
func (c *Client) BlockHeight(ctx context.Context, commitment Commitment) (uint64, error) {
	var h uint64
	err := c.call(ctx, "getBlockHeight", []any{map[string]any{"commitment": commitment}}, &h)
	return h, err
}

// Balance returns the account balance in lamports.
func (c *Client) Balance(ctx context.Context, key PublicKey, commitment Commitment) (uint64, error) {
	var r struct {
		Value uint64 `json:"value"`
	}
	err := c.call(ctx, "getBalance", []any{key.String(), map[string]any{"commitment": commitment}}, &r)
	return r.Value, err
}

func encodeTx(tx *Transaction) (string, error) {
	if err := tx.Verify(); err != nil {
		return "", err
	}
	raw, err := tx.Marshal()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// Send broadcasts a fully signed transaction with preflight simulation and
// returns its ID. A nil error means the node accepted it, not that it landed;
// follow up with WaitForConfirmation.
func (c *Client) Send(ctx context.Context, tx *Transaction) (Signature, error) {
	enc, err := encodeTx(tx)
	if err != nil {
		return Signature{}, err
	}
	var id string
	opts := map[string]any{"encoding": "base64", "preflightCommitment": Confirmed}
	if err := c.call(ctx, "sendTransaction", []any{enc, opts}, &id); err != nil {
		return Signature{}, err
	}
	sig, err := ParseSignature(id)
	if err != nil {
		return Signature{}, err
	}
	if sig != tx.ID() {
		return Signature{}, fmt.Errorf("node returned signature %s, want %s", sig, tx.ID())
	}
	return sig, nil
}

// Simulation is the result of simulateTransaction.
type Simulation struct {
	Err           json.RawMessage `json:"err"` // null on success
	Logs          []string        `json:"logs"`
	UnitsConsumed uint64          `json:"unitsConsumed"`
}

// Simulate runs a fully signed transaction without committing it. The node
// verifies signatures and rejects an unknown blockhash.
func (c *Client) Simulate(ctx context.Context, tx *Transaction) (*Simulation, error) {
	enc, err := encodeTx(tx)
	if err != nil {
		return nil, err
	}
	var r struct {
		Value Simulation `json:"value"`
	}
	opts := map[string]any{"encoding": "base64", "sigVerify": true, "commitment": Confirmed}
	if err := c.call(ctx, "simulateTransaction", []any{enc, opts}, &r); err != nil {
		return nil, err
	}
	if string(r.Value.Err) == "null" {
		r.Value.Err = nil
	}
	return &r.Value, nil
}

// SignatureStatus is the cluster's view of a transaction.
type SignatureStatus struct {
	Slot               uint64          `json:"slot"`
	Confirmations      *uint64         `json:"confirmations"`
	Err                json.RawMessage `json:"err"`
	ConfirmationStatus Commitment      `json:"confirmationStatus"`
}

// Status returns the transaction status, or nil if the cluster has not seen it.
func (c *Client) Status(ctx context.Context, sig Signature) (*SignatureStatus, error) {
	var r struct {
		Value []*SignatureStatus `json:"value"`
	}
	opts := map[string]any{"searchTransactionHistory": true}
	if err := c.call(ctx, "getSignatureStatuses", []any{[]string{sig.String()}, opts}, &r); err != nil {
		return nil, err
	}
	if len(r.Value) != 1 {
		return nil, fmt.Errorf("getSignatureStatuses returned %d results", len(r.Value))
	}
	s := r.Value[0]
	if s != nil && string(s.Err) == "null" {
		s.Err = nil
	}
	return s, nil
}

// WaitForConfirmation polls until the transaction reaches commitment. It
// returns *TxError if the transaction failed on chain and ErrExpired once the
// block height passes lastValidBlockHeight without the transaction landing.
func (c *Client) WaitForConfirmation(ctx context.Context, sig Signature, commitment Commitment, lastValidBlockHeight uint64) (*SignatureStatus, error) {
	if commitment.rank() == 0 {
		return nil, fmt.Errorf("unknown commitment %q", commitment)
	}
	every := c.PollInterval
	if every <= 0 {
		every = time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s, err := c.Status(ctx, sig)
		if err != nil {
			return nil, err
		}
		if s != nil {
			if s.Err != nil {
				return s, &TxError{Raw: s.Err}
			}
			if s.ConfirmationStatus.rank() >= commitment.rank() {
				return s, nil
			}
		} else if lastValidBlockHeight > 0 {
			h, err := c.BlockHeight(ctx, Confirmed)
			if err != nil {
				return nil, err
			}
			if h > lastValidBlockHeight {
				// One last look: it may have landed between the two calls.
				s, err := c.Status(ctx, sig)
				if err != nil {
					return nil, err
				}
				if s == nil {
					return nil, ErrExpired
				}
				continue
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}
