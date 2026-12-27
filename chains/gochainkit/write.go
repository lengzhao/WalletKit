package gochainkit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lengzhao/GoChainKit/cap/asset"
	abi "github.com/lengzhao/GoChainKit/common/contractabi"
	"github.com/lengzhao/GoChainKit/model/account"
	"github.com/lengzhao/GoChainKit/model/system"
	"github.com/lengzhao/WalletKit"
)

type writeOp struct{ contractOp }

func (writeOp) call(t Tx) (account.Call, asset.Amount, error) {
	if system.IsSystemAddress(t.To) {
		return account.Call{}, asset.Amount{}, errors.New("invalid contract call")
	}
	return contractCall(t)
}

func (writeOp) review(t Tx, c *Contract, header string) (string, error) {
	deny := walletkit.ErrUnauthorized
	if c == nil || c.Shard != *t.Shard || c.At == "" || digest(c.Source) != c.Meta.SourceHash {
		return "", deny
	}
	compiler, e1 := ParseAddress(c.Meta.Compiler)
	runtime, e2 := ParseAddress(c.Meta.Runtime)
	addr, e := Preview(c.Source, account.SourceConfig{Compiler: compiler, Runtime: runtime})
	if e1 != nil || e2 != nil || e != nil || addr != t.To || fmt.Sprintf("%x", addr) != c.Meta.Address {
		return "", deny
	}
	f, e := c.Function(t.Method)
	if e != nil || f.View {
		return "", deny
	}
	raw, e := abi.DecodeArgs(t.Args)
	if e != nil || len(raw.Args) != len(f.Inputs) {
		return "", deny
	}
	params := make([]json.RawMessage, len(raw.Args))
	for i, arg := range raw.Args {
		decoder := abi.Function{Outputs: f.Inputs[i : i+1]}
		v, e := decoder.Decode(arg.Data)
		if e != nil {
			return "", e
		}
		params[i], e = json.Marshal(v)
		if e != nil {
			return "", e
		}
	}
	encoded, e := f.Encode(params)
	if e != nil || !bytes.Equal(encoded, t.Args) {
		return "", deny
	}
	inputs, _ := json.Marshal(f.Inputs)
	values, _ := json.Marshal(params)
	return "Write\n" + header + fmt.Sprintf("Anchor %q\nSource SHA256 %s\nCompiler %x\nRuntime %x\nABI SHA256 %s\nInputs %s\nParameters %s", c.At, c.Meta.SourceHash, compiler, runtime, c.Meta.ABIHash, inputs, values), nil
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
