package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"github.com/lengzhao/GoChainKit/cap/asset"
	q "github.com/lengzhao/GoChainKit/cap/query/account"
	"github.com/lengzhao/GoChainKit/model/account"
	walletkit "github.com/lengzhao/WalletKit"
	gck "github.com/lengzhao/WalletKit/chains/gochainkit"
)

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// ErrContractNotFound indicates missing contract metadata at the shard tip.
var ErrContractNotFound = errors.New("contract not found")

func (g *Gateway) Contract(ctx context.Context, shard uint64, address asset.Address, at string) (gck.Contract, error) {
	var out gck.Contract
	path := fmt.Sprintf("/v1/shards/%d/contracts/%x", shard, address[:])
	read := func(suffix string) (gck.Contract, error) {
		var v struct {
			gck.Contract
			Reported *uint64 `json:"shard"`
		}
		if at != "" {
			suffix += "?at=" + url.QueryEscape(at)
		}
		if err := g.client().Query(ctx, path+suffix, &v); err != nil {
			return gck.Contract{}, err
		}
		if v.Reported != nil && *v.Reported != shard {
			return gck.Contract{}, errors.New("contract shard mismatch")
		}
		if v.At == "" || at != "" && v.At != at || v.Meta.Address != hex.EncodeToString(address[:]) {
			return gck.Contract{}, errors.New("contract address or anchor mismatch")
		}
		return v.Contract, nil
	}
	out, err := read("")
	if err != nil {
		var api *APIError
		if at == "" && errors.As(err, &api) && api.Status == 404 && api.Code == "not_found" {
			return gck.Contract{}, fmt.Errorf("%w: %w", ErrContractNotFound, err)
		}
		return gck.Contract{}, err
	}
	at = out.At
	out.Shard = shard
	src, err := read("/source")
	if err != nil {
		return gck.Contract{}, err
	}
	compiler, e1 := gck.ParseAddress(out.Meta.Compiler)
	runtime, e2 := gck.ParseAddress(out.Meta.Runtime)
	want, e := gck.Preview(src.Source, account.SourceConfig{Compiler: compiler, Runtime: runtime})
	if e1 != nil || e2 != nil || e != nil || want != address || digest(src.Source) != out.Meta.SourceHash {
		return gck.Contract{}, errors.New("source commitment mismatch")
	}
	out.Source = src.Source
	if out.Meta.Status == "Active" {
		a, err := read("/abi")
		if err != nil {
			return gck.Contract{}, err
		}
		if digest(a.ABI) != out.Meta.ABIHash || len(a.ABI) == 0 {
			return gck.Contract{}, errors.New("ABI commitment mismatch")
		}
		out.ABI = a.ABI
	}
	return out, nil
}

func (g *Gateway) Query(ctx context.Context, c gck.Contract, gas uint64, name string, params ...json.RawMessage) (any, q.Receipt, error) {
	var out struct {
		At     string
		Result q.Receipt
	}
	f, e := c.Function(name)
	if e != nil {
		return nil, out.Result, e
	}
	if !f.View || gas == 0 || c.At == "" {
		return nil, out.Result, errors.New("anchored view and gas required")
	}
	if _, e = f.Encode(params); e != nil {
		return nil, out.Result, e
	}
	in := struct {
		Address, Method string
		GasLimit        uint64
		Params          []json.RawMessage
	}{c.Meta.Address, name, gas, params}
	if e = g.client().ContractView(ctx, c.Shard, c.At, in, &out); e != nil {
		return nil, out.Result, e
	}
	if out.At != c.At || out.Result.Status != account.StatusSuccess {
		return nil, out.Result, fmt.Errorf("view at %q returned %q", out.At, out.Result.Status)
	}
	v, e := f.Decode(out.Result.Output)
	return v, out.Result, e
}

// ContractBalance reads the contract account at the verified snapshot.
func (g *Gateway) ContractBalance(ctx context.Context, c gck.Contract) (string, error) {
	a, err := gck.ParseAddress(c.Meta.Address)
	if err != nil || c.At == "" {
		return "", errors.New("invalid contract snapshot")
	}
	var v struct {
		At, Address string
		Balance     *asset.Amount
		Shard       *uint64
	}
	path := fmt.Sprintf("/v1/shards/%d/accounts/%x?at=%s", c.Shard, a[:], url.QueryEscape(c.At))
	if err := g.client().Query(ctx, path, &v); err != nil {
		return "", err
	}
	if v.At != c.At || v.Address != c.Meta.Address || v.Balance == nil || v.Shard != nil && *v.Shard != c.Shard {
		return "", errors.New("contract balance snapshot mismatch")
	}
	return v.Balance.String(), nil
}

// CheckPublication only treats a missing contract record as an available address.
// A missing ABI or source at an existing address must never enable a retry.
func (g *Gateway) CheckPublication(ctx context.Context, t gck.Tx) error {
	if t.Kind != gck.KindPublish || t.Shard == nil {
		return walletkit.ErrUnauthorized
	}
	pub, err := account.DecodePublish(t.Args)
	if err != nil {
		return err
	}
	addr := pub.Address()
	var c gck.Contract
	path := fmt.Sprintf("/v1/shards/%d/contracts/%x", *t.Shard, addr[:])
	if err = g.client().Query(ctx, path, &c); err != nil {
		if api, ok := err.(*APIError); ok && api.Status == 404 && api.Code == "not_found" {
			return nil
		}
		return err
	}
	if c.At == "" || c.Meta.Address != fmt.Sprintf("%x", addr[:]) {
		return fmt.Errorf("contract address or anchor mismatch")
	}
	return fmt.Errorf("合约已存在 %s，交易 %s，结算高度 %d，拒绝码 %d", c.Meta.Status, c.Meta.Transaction, c.Meta.Due, c.Meta.Code)
}
