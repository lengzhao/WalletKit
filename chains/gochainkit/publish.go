package gochainkit

import (
	"context"
	"errors"
	"fmt"

	"github.com/lengzhao/GoChainKit/cap/asset"
	"github.com/lengzhao/GoChainKit/model/account"
	"github.com/lengzhao/GoChainKit/model/system"
	"github.com/lengzhao/WalletKit"
)

type publishOp struct{ contractOp }

func (publishOp) call(t Tx) (account.Call, asset.Amount, error) {
	if !t.Allowance.IsZero() || t.To != system.ContractManager.Address() || t.Method != "Publish" {
		return account.Call{}, asset.Amount{}, errors.New("invalid publication")
	}
	return contractCall(t)
}

func (publishOp) review(t Tx, c *Contract, header string) (string, error) {
	deny := walletkit.ErrUnauthorized
	pub, e := account.DecodePublish(t.Args)
	if e != nil || c != nil {
		return "", deny
	}
	return "Publish\n" + header + fmt.Sprintf("Address %x\nSource SHA256 %s\nVersion %d\nCompiler %x\nRuntime %x\nSource %q", pub.Address(), digest(pub.Source), pub.Version, pub.Compiler, pub.Runtime, pub.Source), nil
}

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

// CheckPublication only treats a missing contract record as an available address.
// A missing ABI or source at an existing address must never enable a retry.
func (g *Gateway) CheckPublication(ctx context.Context, t Tx) error {
	if t.Kind != KindPublish || t.Shard == nil {
		return walletkit.ErrUnauthorized
	}
	pub, err := account.DecodePublish(t.Args)
	if err != nil {
		return err
	}
	addr := pub.Address()
	var c Contract
	path := fmt.Sprintf("/v1/shards/%d/contracts/%x", *t.Shard, addr[:])
	if err = g.do(ctx, "GET", path, nil, &c); err != nil {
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
