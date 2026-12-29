package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/lengzhao/GoChainKit/cap/asset"
	query "github.com/lengzhao/GoChainKit/cap/query/account"
	"github.com/lengzhao/GoChainKit/model/account"
	wallet "github.com/lengzhao/GoChainKit/wallet/account"
	kit "github.com/lengzhao/WalletKit/chains/gochainkit"
	gckgw "github.com/lengzhao/WalletKit/chains/gochainkit/gateway"
	native "github.com/lengzhao/WalletKit/chains/gochainkit/webauthn"
)

// Deploy hex uses two bytes per code byte. Publish source can expand to
// six bytes per byte in JSON (Unicode escapes). Reserve room for the envelope.
const (
	defaultBodyBytes = 64 << 10
	prepareBodyBytes = 6*account.MaxCodeBytes + defaultBodyBytes
)

type contractInput struct {
	At, ABIHash                                                    string
	RawDeployID                                                    string
	Shard                                                          uint64
	Op, Target, Method, Allowance, Source, Compiler, Runtime, Code string
	Gas                                                            uint64
	Params                                                         []json.RawMessage
}

func enabled(shard uint64, op string) bool {
	if shard == 0 || (op != "CALL" && op != "DEPLOY" && op != "PUBLISH") {
		return false
	}
	for _, key := range strings.Split(os.Getenv("GCK_DEV_SPC"), ",") {
		if key == fmt.Sprintf("%d/%s", shard, op) {
			return true
		}
	}
	return false
}

func (s *server) contract(ctx context.Context, m metadata, pub []byte, q contractInput) (any, error) {
	if (q.RawDeployID != "" && (q.Op != "CALL" || q.Source != "" || q.Compiler != "" || q.Runtime != "")) || (q.Op == "CALL" && q.Code != "") {
		return nil, errors.New("raw calls require CALL and a local deployment ID only")
	}
	if !enabled(q.Shard, q.Op) {
		return nil, errors.New("contract SPC disabled on this shard")
	}
	if (q.Op == "DEPLOY" && len(q.Code) > 2*account.MaxCodeBytes) || (q.Op == "PUBLISH" && len(q.Source) > account.MaxCodeBytes) {
		return nil, fmt.Errorf("%s payload exceeds %d bytes", q.Op, account.MaxCodeBytes)
	}
	p, e := s.gw.SigningPlatform(ctx, q.Shard)
	if e != nil {
		return nil, e
	}
	sh, ok := p.Shard(q.Shard)
	if !ok {
		return nil, errors.New("missing shard")
	}
	addr, e := wallet.SPCAddress(pub)
	if e != nil {
		return nil, e
	}
	state, e := s.gw.Account(ctx, q.Shard, addr)
	if e != nil {
		return nil, e
	}
	if state.Nonce == ^uint64(0) {
		return nil, errors.New("nonce exhausted")
	}
	tx := account.Transaction{Shard: account.ShardID(q.Shard), Nonce: state.Nonce + 1, PublicKey: pub}
	var snapshot *kit.Contract
	var raw *rawSnapshot
	if q.Allowance != "" {
		tx.Allowance, e = asset.ParseCoins(q.Allowance)
		if e != nil {
			return nil, e
		}
	}
	switch q.Op {
	case "CALL":
		target, err := kit.ParseAddress(q.Target)
		if err != nil {
			return nil, err
		}
		if q.RawDeployID != "" {
			raw, err = s.rawCall(ctx, p, pub, q, target)
			if err != nil {
				return nil, err
			}
			tx.Call = raw.call
			break
		}
		gw := gckgw.Gateway{Base: s.gw.BaseURL, HTTP: s.gw.HTTP}
		c, err := gw.Contract(ctx, q.Shard, target, "")
		if err != nil {
			return nil, err
		}
		if q.ABIHash != "" && q.ABIHash != c.Meta.ABIHash {
			return nil, errors.New("合约接口已更新，请重新导入")
		}
		snapshot = &c
		platform := kit.Platform{Platform: p.Platform, Shards: []kit.Shard{kit.Shard(*sh)}}
		call, err := platform.BuildCall(c, tx.Nonce, q.Gas, q.Method, q.Params...)
		if err != nil {
			return nil, err
		}
		tx.Call = account.Call{Contract: target, Method: call.Method, Args: call.Args, GasLimit: call.GasLimit}
	case "PUBLISH":
		if q.Compiler == "" && q.Runtime == "" {
			q.Compiler = fmt.Sprintf("%x", sha256.Sum256([]byte("gck/source/compiler/v1")))
			q.Runtime = fmt.Sprintf("%x", sha256.Sum256([]byte("gck/source/runtime/v1")))
		}
		compiler, err := kit.ParseAddress(q.Compiler)
		if err != nil {
			return nil, err
		}
		runtime, err := kit.ParseAddress(q.Runtime)
		if err != nil {
			return nil, err
		}
		tx.Call, e = account.PublishCall([]byte(q.Source), compiler, runtime, q.Gas)
		if e != nil {
			return nil, e
		}
	case "DEPLOY":
		code, err := hex.DecodeString(q.Code)
		if err != nil {
			return nil, err
		}
		tx.Call = account.DeployCall(code, q.Gas)
	}
	pay, review, e := quoteSnapshot(p, tx, snapshot, raw)
	if e != nil {
		return nil, e
	}
	total, e := asset.ParseCoins(pay.Value)
	if e != nil || state.Balance.Less(total) {
		return nil, errors.New("insufficient balance including fee")
	}
	id := "pay/" + rand.Text()
	s.save(id, pending{expires: time.Now().Add(2 * time.Minute), meta: m, payment: pay})
	return object{"id": id, "review": review, "payment": native.PaymentRequest(pay, m.ID)}, nil
}

func quoteContract(p *query.Platform, tx account.Transaction, c *kit.Contract) (wallet.SPCPayment, string, error) {
	return quoteSnapshot(p, tx, c, nil)
}
func quoteSnapshot(p *query.Platform, tx account.Transaction, c *kit.Contract, raw *rawSnapshot) (wallet.SPCPayment, string, error) {
	pay, e := wallet.PrepareSPCTransaction(p, tx)
	if e != nil {
		return wallet.SPCPayment{}, "", e
	}

	final := pay.Transaction()
	var review string
	if raw != nil {
		if c != nil {
			return wallet.SPCPayment{}, "", errors.New("ambiguous contract")
		}
		review, e = raw.review(p, final)
	} else {
		review, e = kit.ReviewSPCContract(final, c)
	}
	if e != nil {
		return wallet.SPCPayment{}, "", e
	}
	total, e := final.Allowance.Add(final.MaxFee)
	if e != nil || pay.Currency != "GCK" || pay.Value != total.Coins() {
		return wallet.SPCPayment{}, "", errors.New("incompatible contract display")
	}
	sh, _ := p.Shard(*final.Shard)
	return pay, fmt.Sprintf("%s\nNetwork %q\nPlatform %s\nGenesis %s\n%s", pay.PayeeName, sh.Network, p.Platform, sh.Chain, review), nil
}
