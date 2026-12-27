package gochainkit

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	assetcap "github.com/lengzhao/GoChainKit/cap/asset"
	query "github.com/lengzhao/GoChainKit/cap/query/account"
	shardcap "github.com/lengzhao/GoChainKit/cap/shard"
	accountclient "github.com/lengzhao/GoChainKit/client/account"
	"github.com/lengzhao/GoChainKit/client/gateway"
	"github.com/lengzhao/GoChainKit/client/httpapi"
	"github.com/lengzhao/GoChainKit/model/account"
)

// Gateway adapts the shard gateway client to WalletKit intents and receipts.
type Gateway struct {
	Base string
	HTTP *http.Client // nil uses a 30 second timeout
}

type APIError = httpapi.APIError
type Admission = gateway.Admission

var defaultClient = &http.Client{Timeout: 30 * time.Second}

func (g *Gateway) client() *gateway.Gateway {
	c := g.HTTP
	if c == nil {
		c = defaultClient
	}
	return &gateway.Gateway{BaseURL: g.Base, HTTP: c}
}

// Contract endpoints share transport and error decoding with the chain client.
func (g *Gateway) do(ctx context.Context, method, path string, in, out any) error {
	c := g.client()
	return (&httpapi.Client{BaseURL: c.BaseURL, HTTP: c.HTTP}).Request(ctx, method, path, in, out)
}

func (g *Gateway) Platform(ctx context.Context) (*Platform, error) {
	p, err := g.client().Platform(ctx)
	if err != nil {
		return nil, err
	}
	out := &Platform{Platform: p.Platform}
	for _, s := range p.Shards {
		out.Shards = append(out.Shards, Shard(s))
	}
	return out, out.Check()
}

// AccountState is an account on one chain.
type AccountState struct {
	Address string `json:"address"`
	Shard   uint64 `json:"shard"`
	Balance uint64 `json:"balance,string"`
	Nonce   uint64 `json:"nonce,string"`
}

func (g *Gateway) Account(ctx context.Context, s uint64, a assetcap.Address) (AccountState, error) {
	state, err := g.client().Account(ctx, s, a)
	if err != nil {
		return AccountState{}, err
	}
	n, ok := state.Balance.Uint64()
	if !ok {
		return AccountState{}, errors.New("gochainkit: balance exceeds uint64")
	}
	return AccountState{Address: state.Address, Shard: s, Balance: n, Nonce: state.Nonce}, nil
}

func (s Signed) submission() query.Signed {
	return query.Signed{ID: s.ID, Shard: s.Shard, Data: s.Data}
}

func (g *Gateway) Submit(ctx context.Context, s Signed) (Admission, error) {
	a, err := g.client().Submit(ctx, s.submission())
	// WalletKit reports an already confirmed transaction as idempotent success.
	if errors.Is(err, gateway.ErrDuplicate) {
		err = nil
	}
	if err == nil && a.ID != s.ID {
		return a, fmt.Errorf("gochainkit: node admitted %s, signed %s", a.ID, s.ID)
	}
	return a, err
}

// TxStatus is a transaction's status on one shard.
type TxStatus struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	BlockID string `json:"blockId,omitempty"`
	Index   uint64 `json:"index,string"`
}

func (g *Gateway) Transaction(ctx context.Context, id string, s uint64) (TxStatus, error) {
	st, err := g.client().Transaction(ctx, id, s)
	return TxStatus{ID: st.ID, Status: st.Status, BlockID: st.BlockID, Index: st.Index}, err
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
	raw, err := g.client().Receipt(ctx, id, s)
	if err != nil {
		return Receipt{}, err
	}
	return g.decodeReceipt(ctx, raw)
}

func (g *Gateway) decodeReceipt(ctx context.Context, in gateway.RawReceipt) (Receipt, error) {
	decoded, err := accountclient.DecodeReceipt(in)
	if err != nil {
		return Receipt{}, err
	}
	out := Receipt{ID: in.ID, Shard: in.Shard, BlockID: in.BlockID, Index: in.Index, Contract: &decoded.Receipt}
	if len(decoded.Messages) > 0 {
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
		if len(ms) == 0 {
			return out, errors.New("missing outbound message")
		}
		out.Outbound = &ms[0]
	}
	return out, nil
}

// Wait binds the receipt to the confirmed block and index before checking intent.
func (g *Gateway) Wait(ctx context.Context, s Signed) (Receipt, error) {
	tx, err := s.Decode()
	if err != nil {
		return Receipt{}, err
	}
	raw, err := g.client().Wait(ctx, s.ID, s.Shard)
	if err != nil {
		return Receipt{}, err
	}
	r, err := g.decodeReceipt(ctx, raw)
	if err != nil {
		return r, err
	}
	if err = checkReceipt(s, tx, r); err != nil {
		return r, err
	}
	r.Transfer = tx.Kind == KindTransfer
	return r, nil
}

// CheckReceipt verifies that r is the receipt of s on its executing shard:
// same transaction ID and shard, in a block, and of the transaction's kind.
func CheckReceipt(s Signed, r Receipt) error {
	t, err := s.Decode()
	if err != nil {
		return err
	}
	return checkReceipt(s, t, r)
}

func checkReceipt(s Signed, t Tx, r Receipt) error {
	switch {
	case r.ID != s.ID:
		return fmt.Errorf("gochainkit: receipt is for %s, not %s", r.ID, s.ID)
	case r.Shard != s.Shard:
		return fmt.Errorf("gochainkit: receipt from shard %d, transaction executes on %d", r.Shard, s.Shard)
	case r.BlockID == "":
		return errors.New("gochainkit: receipt without block")
	}
	op := t.operation()
	if op == nil {
		return errReceiptKind
	}
	return op.check(s, t, r)
}

var errReceiptKind = errors.New("gochainkit: receipt kind does not match the transaction")
