package gochainkit

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lengzhao/GoChainKit/model/system"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	assetcap "github.com/lengzhao/GoChainKit/cap/asset"
	shardcap "github.com/lengzhao/GoChainKit/cap/shard"
	"github.com/lengzhao/GoChainKit/model/account"
)

// Gateway is a client of `gochainkit-shard gateway` (or a single node's API).
type Gateway struct {
	Base string
	HTTP *http.Client // nil uses a client with a 30 s timeout
}

// APIError is a non-2xx answer from the gateway or a node.
type APIError struct {
	Status int
	Code   string
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("gochainkit: HTTP %d %s: %s", e.Status, e.Code, strings.TrimSpace(e.Body))
}

var defaultClient = &http.Client{Timeout: 30 * time.Second}

func (g *Gateway) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(g.Base, "/")+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := g.HTTP
	if c == nil {
		c = defaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var wire struct {
			Error struct{ Code string } `json:"error"`
		}
		_ = json.Unmarshal(data, &wire)
		return &APIError{Status: resp.StatusCode, Code: wire.Error.Code, Body: string(data)}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

// Platform reads the shard count, each chain's network and ShardChainID and
// its fee table entry. Every shard must be reachable.
func (g *Gateway) Platform(ctx context.Context) (*Platform, error) {
	var in struct {
		Platform   string `json:"platform"`
		ShardCount uint64 `json:"shardCount"`
		Shards     []struct {
			ID        uint64 `json:"id"`
			Network   string `json:"network"`
			Chain     string `json:"chain"`
			Reachable bool   `json:"reachable"`
			Error     string `json:"error"`
		} `json:"shards"`
	}
	if err := g.do(ctx, http.MethodGet, "/v1/shards", nil, &in); err != nil {
		return nil, err
	}
	if int(in.ShardCount) != len(in.Shards) {
		return nil, fmt.Errorf("gochainkit: shardCount %d with %d shards", in.ShardCount, len(in.Shards))
	}
	p := &Platform{Platform: in.Platform}
	for _, s := range in.Shards {
		if !s.Reachable {
			return nil, fmt.Errorf("gochainkit: shard %d unreachable: %s", s.ID, s.Error)
		}
		var fees struct {
			From uint64          `json:"from"`
			Fees account.FeeRule `json:"fees"`
		}
		if err := g.do(ctx, http.MethodGet, fmt.Sprintf("/v1/fees?shard=%d", s.ID), nil, &fees); err != nil {
			return nil, fmt.Errorf("gochainkit: shard %d fees: %w", s.ID, err)
		}
		fees.Fees.From = fees.From
		p.Shards = append(p.Shards, Shard{ID: s.ID, Network: s.Network, Chain: s.Chain, Fees: fees.Fees})
	}
	return p, p.Check()
}

// AccountState is an account on one chain.
type AccountState struct {
	Address string `json:"address"`
	Shard   uint64 `json:"shard"`
	Balance uint64 `json:"balance,string"`
	Nonce   uint64 `json:"nonce,string"`
}

// Account reads address a on shard s.
func (g *Gateway) Account(ctx context.Context, s uint64, a assetcap.Address) (AccountState, error) {
	var out AccountState
	err := g.do(ctx, http.MethodGet, fmt.Sprintf("/v1/shards/%d/accounts/%s", s, hex.EncodeToString(a[:])), nil, &out)
	out.Shard = s
	return out, err
}

// Admission is the node's answer to a submission.
type Admission struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	BlockID string `json:"blockId,omitempty"`
}

// Submit sends a signed transaction; the gateway routes it by its signed
// Shard. The node decodes and verifies it before admission.
func (g *Gateway) Submit(ctx context.Context, s Signed) (Admission, error) {
	var a Admission
	if err := g.do(ctx, http.MethodPost, "/v1/transactions", map[string]string{"data": s.Data}, &a); err != nil {
		return a, err
	}
	if a.ID != s.ID {
		return a, fmt.Errorf("gochainkit: node admitted %s, signed %s", a.ID, s.ID)
	}
	return a, nil
}

// TxStatus is a transaction's status on one shard.
type TxStatus struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	BlockID string `json:"blockId,omitempty"`
	Index   uint64 `json:"index,string"`
}

func (g *Gateway) Transaction(ctx context.Context, id string, s uint64) (TxStatus, error) {
	var out TxStatus
	err := g.do(ctx, http.MethodGet, "/v1/transactions/"+id+"?shard="+strconv.FormatUint(uint64(s), 10), nil, &out)
	return out, err
}

// Receipt is a confirmed transaction's receipt on its executing shard.
type Receipt struct {
	ID       string           `json:"id"`
	Shard    uint64           `json:"shard"`
	BlockID  string           `json:"blockId"`
	Index    uint64           `json:"index,string"`
	Transfer bool             `json:"transfer,omitempty"`
	Contract *account.Receipt `json:"contract,omitempty"`
	// Outbound is the first-hop envelope a cross-shard transfer emitted on
	// its executing shard. It proves the debit and the message, not the
	// credit on the destination (that needs GoChainKit S6).
	Outbound *shardcap.Envelope `json:"outbound,omitempty"`
}

func (g *Gateway) Receipt(ctx context.Context, id string, s uint64) (Receipt, error) {
	var in struct {
		ID      string `json:"id"`
		Data    []byte `json:"data"`
		BlockID string `json:"blockId"`
		Index   uint64 `json:"index,string"`
	}
	if err := g.do(ctx, http.MethodGet, fmt.Sprintf("/v1/shards/%d/receipts/%s", s, id), nil, &in); err != nil {
		return Receipt{}, err
	}
	out := Receipt{ID: in.ID, Shard: s, BlockID: in.BlockID, Index: in.Index}
	r, err := account.DecodeReceipt(in.Data)
	if err != nil {
		return out, err
	}
	out.Contract = &r
	if len(r.Messages) > 0 {
		p, err := g.Platform(ctx)
		if err != nil {
			return out, err
		}
		id, err := hex.DecodeString(p.Platform)
		if err != nil || len(id) != 32 {
			return out, errors.New("invalid platform")
		}
		ms, err := account.ReceiptMessages(in.Data, [32]byte(id))
		if err != nil {
			return out, err
		}
		out.Outbound = &ms[0]
	}
	return out, nil
}

// Wait polls until s is confirmed on its executing shard, then returns the
// receipt after checking it belongs to s.
func (g *Gateway) Wait(ctx context.Context, s Signed) (Receipt, error) {
	for {
		st, err := g.Transaction(ctx, s.ID, s.Shard)
		if err == nil && st.Status == "confirmed" {
			r, err := g.Receipt(ctx, s.ID, s.Shard)
			if err != nil {
				return r, err
			}
			if tx, e := s.Decode(); e == nil && tx.Kind == KindTransfer && r.Contract != nil && r.Contract.Status == account.StatusSuccess && r.Outbound == nil {
				r.Transfer = true
			}
			return r, CheckReceipt(s, r)
		}
		var api *APIError
		if err != nil && !(errors.As(err, &api) && api.Status == http.StatusNotFound) {
			return Receipt{}, err
		}
		select {
		case <-ctx.Done():
			return Receipt{}, fmt.Errorf("gochainkit: %s not confirmed on shard %d: %w", s.ID, s.Shard, ctx.Err())
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// CheckReceipt verifies that r is the receipt of s on its executing shard:
// same transaction ID and shard, in a block, and of the transaction's kind.
func CheckReceipt(s Signed, r Receipt) error {
	t, err := s.Decode()
	if err != nil {
		return err
	}
	switch {
	case r.ID != s.ID:
		return fmt.Errorf("gochainkit: receipt is for %s, not %s", r.ID, s.ID)
	case r.Shard != s.Shard:
		return fmt.Errorf("gochainkit: receipt from shard %d, transaction executes on %d", r.Shard, s.Shard)
	case r.BlockID == "":
		return errors.New("gochainkit: receipt without block")
	}
	switch t.Kind {
	case KindTransfer:
		if !r.Transfer && (r.Contract == nil || r.Contract.Status != account.StatusSuccess || r.Outbound != nil) {
			return errors.New("gochainkit: receipt kind does not match the transaction")
		}
		return nil
	case KindXTransfer:
		return checkOutbound(s, t, r.Outbound)
	}
	if r.Contract == nil || r.Transfer {
		return errors.New("gochainkit: receipt kind does not match the transaction")
	}
	return nil
}

// checkOutbound binds a cross-shard receipt's envelope to the transaction:
// origin shard and transaction, destination, sender, recipient and amount.
func checkOutbound(s Signed, t Tx, m *shardcap.Envelope) error {
	if m == nil {
		return errors.New("gochainkit: cross-shard transfer receipt without envelope")
	}
	id, err := hex.DecodeString(s.ID)
	if err != nil || len(id) != len(m.OriginTx) {
		return errors.New("gochainkit: malformed transaction ID")
	}
	name, raw, err := system.Receiver(*m)
	if err != nil || name != system.Receive {
		return errors.New("invalid receiver")
	}
	pay, err := shardcap.DecodeTransfer(raw)
	v, errTx := t.Transaction()
	if errTx != nil {
		return errTx
	}
	switch {
	case err != nil:
		return fmt.Errorf("gochainkit: cross-shard receipt payload: %w", err)
	case m.Seq != 0 || m.Origin != s.Shard || !bytes.Equal(m.OriginTx[:], id):
		return errors.New("gochainkit: cross-shard receipt is for another transaction")
	case t.DstShard == nil || m.Dst != *t.DstShard:
		return errors.New("gochainkit: cross-shard receipt has another destination")
	case pay.From != v.Sender() || pay.To != t.To || pay.Amount != assetcap.Units(t.Amount):
		return errors.New("gochainkit: cross-shard receipt does not match sender, recipient or amount")
	}
	return nil
}
