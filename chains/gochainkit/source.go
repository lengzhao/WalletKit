package gochainkit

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
	abi "github.com/lengzhao/GoChainKit/common/contractabi"
	"github.com/lengzhao/GoChainKit/model/account"
)

func Preview(source []byte, cfg account.SourceConfig) (asset.Address, error) {
	c, e := account.PublishCall(source, cfg.Compiler, cfg.Runtime, 1)
	if e != nil {
		return asset.Address{}, e
	}
	pub, e := account.DecodePublish(c.Args)
	if e != nil {
		return asset.Address{}, e
	}
	return pub.Address(), nil
}
func (p *Platform) BuildPublish(shard, nonce uint64, source []byte, cfg account.SourceConfig) (Tx, error) {
	if cfg.Window != nil && *cfg.Window == 0 {
		return Tx{}, errors.New("zero compile window")
	}
	gas, e := cfg.PublishGas(uint64(len(source)))
	if e != nil {
		return Tx{}, e
	}
	c, e := account.PublishCall(source, cfg.Compiler, cfg.Runtime, gas)
	if e != nil {
		return Tx{}, e
	}
	return p.build(shard, nonce, KindPublish, c)
}
func (p *Platform) build(shard, nonce uint64, kind int, c account.Call) (Tx, error) {
	if nonce == 0 {
		return Tx{}, errors.New("nonce required")
	}
	t := Tx{Kind: kind, Shard: account.ShardID(shard), Nonce: nonce, To: c.Contract, Method: c.Method, Args: c.Args, GasLimit: c.GasLimit}
	fee, e := p.Quote(t)
	if e != nil {
		return Tx{}, e
	}
	t.Fee = fee
	return t, nil
}

// Contract is the gateway snapshot at At. ABI and Source are checked against
// the metadata returned by that gateway, not an independent consensus proof.
type Contract struct {
	Shard  uint64 `json:"-"`
	At     string
	Height uint64
	Meta   q.Source `json:"contract"`
	ABI    json.RawMessage
	Source []byte
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

// ErrContractNotFound indicates missing contract metadata at the shard tip.
var ErrContractNotFound = errors.New("contract not found")

func (g *Gateway) Contract(ctx context.Context, shard uint64, address asset.Address, at string) (Contract, error) {
	var out Contract
	path := fmt.Sprintf("/v1/shards/%d/contracts/%x", shard, address[:])
	read := func(suffix string) (Contract, error) {
		var v struct {
			Contract
			Reported *uint64 `json:"shard"`
		}
		if at != "" {
			suffix += "?at=" + url.QueryEscape(at)
		}
		if err := g.do(ctx, "GET", path+suffix, nil, &v); err != nil {
			return Contract{}, err
		}
		if v.Reported != nil && *v.Reported != shard {
			return Contract{}, errors.New("contract shard mismatch")
		}
		if v.At == "" || at != "" && v.At != at || v.Meta.Address != hex.EncodeToString(address[:]) {
			return Contract{}, errors.New("contract address or anchor mismatch")
		}
		return v.Contract, nil
	}
	out, err := read("")
	if err != nil {
		var api *APIError
		if at == "" && errors.As(err, &api) && api.Status == 404 && api.Code == "not_found" {
			return Contract{}, fmt.Errorf("%w: %w", ErrContractNotFound, err)
		}
		return Contract{}, err
	}
	at = out.At
	out.Shard = shard
	src, err := read("/source")
	if err != nil {
		return Contract{}, err
	}
	compiler, e1 := ParseAddress(out.Meta.Compiler)
	runtime, e2 := ParseAddress(out.Meta.Runtime)
	want, e := Preview(src.Source, account.SourceConfig{Compiler: compiler, Runtime: runtime})
	if e1 != nil || e2 != nil || e != nil || want != address || digest(src.Source) != out.Meta.SourceHash {
		return Contract{}, errors.New("source commitment mismatch")
	}
	out.Source = src.Source
	if out.Meta.Status == "Active" {
		a, err := read("/abi")
		if err != nil {
			return Contract{}, err
		}
		if digest(a.ABI) != out.Meta.ABIHash || len(a.ABI) == 0 {
			return Contract{}, errors.New("ABI commitment mismatch")
		}
		out.ABI = a.ABI
	}
	return out, nil
}
func (c Contract) Function(name string) (abi.Function, error) {
	var a struct {
		Version   int
		Functions []abi.Function
	}
	if c.Meta.Status != "Active" || digest(c.ABI) != c.Meta.ABIHash || json.Unmarshal(c.ABI, &a) != nil || a.Version != 3 {
		return abi.Function{}, errors.New("active contract with matching ABI required")
	}
	for _, f := range a.Functions {
		if f.Name == name {
			if n := len(f.Outputs); n > 0 && f.Outputs[n-1].Type == "error" {
				f.Outputs = f.Outputs[:n-1]
			}
			return f, nil
		}
	}
	return abi.Function{}, fmt.Errorf("unknown method %q", name)
}
func (p *Platform) BuildCall(c Contract, nonce, gas uint64, name string, params ...json.RawMessage) (Tx, error) {
	f, e := c.Function(name)
	if e != nil {
		return Tx{}, e
	}
	if c.At == "" {
		return Tx{}, errors.New("missing contract anchor")
	}
	if f.View {
		return Tx{}, errors.New("use Query for view")
	}
	addr, e := ParseAddress(c.Meta.Address)
	if e != nil {
		return Tx{}, e
	}
	args, e := f.Encode(params)
	if e != nil {
		return Tx{}, e
	}
	return p.build(c.Shard, nonce, KindCall, account.Call{Contract: addr, Method: name, Args: args, GasLimit: gas})
}
func (g *Gateway) Query(ctx context.Context, c Contract, gas uint64, name string, params ...json.RawMessage) (any, q.Receipt, error) {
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
	path := fmt.Sprintf("/v1/shards/%d/contracts/query?at=%s", c.Shard, url.QueryEscape(c.At))
	in := struct {
		Address, Method string
		GasLimit        uint64
		Params          []json.RawMessage
	}{c.Meta.Address, name, gas, params}
	if e = g.do(ctx, "POST", path, in, &out); e != nil {
		return nil, out.Result, e
	}
	if out.At != c.At || out.Result.Status != account.StatusSuccess {
		return nil, out.Result, fmt.Errorf("view at %q returned %q", out.At, out.Result.Status)
	}
	v, e := f.Decode(out.Result.Output)
	return v, out.Result, e
}

// ContractBalance reads the contract account at the verified snapshot.
func (g *Gateway) ContractBalance(ctx context.Context, c Contract) (string, error) {
	a, err := ParseAddress(c.Meta.Address)
	if err != nil || c.At == "" {
		return "", errors.New("invalid contract snapshot")
	}
	var v struct {
		At, Address string
		Balance     *asset.Amount
		Shard       *uint64
	}
	path := fmt.Sprintf("/v1/shards/%d/accounts/%x?at=%s", c.Shard, a[:], url.QueryEscape(c.At))
	if err := g.do(ctx, "GET", path, nil, &v); err != nil {
		return "", err
	}
	if v.At != c.At || v.Address != c.Meta.Address || v.Balance == nil || v.Shard != nil && *v.Shard != c.Shard {
		return "", errors.New("contract balance snapshot mismatch")
	}
	return v.Balance.String(), nil
}
