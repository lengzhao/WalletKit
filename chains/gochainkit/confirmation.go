package gochainkit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"

	abi "github.com/lengzhao/GoChainKit/common/contractabi"
	"github.com/lengzhao/GoChainKit/model/account"
	"github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/passkey"
)

// ContractPrompt must display the whole immutable review and obtain fresh consent.
type ContractPrompt func(context.Context, string) error

// TerminalPrompt uses a fresh challenge so a buffered answer cannot approve another request.
func TerminalPrompt(in io.Reader, out io.Writer) ContractPrompt {
	return func(ctx context.Context, review string) error {
		var token [6]byte
		rand.Read(token[:])
		code := fmt.Sprintf("%x", token)
		if _, err := fmt.Fprintf(out, "%s\nType %s to sign or cancel to decline: ", review, code); err != nil {
			return err
		}
		var answer string
		if _, err := fmt.Fscan(in, &answer); err != nil || answer != code {
			return walletkit.ErrRejected
		}
		return ctx.Err()
	}
}

// SignContract requires a trusted active gateway snapshot for Write and nil for Publish.
// Callers must serialize edits with signing. No approval is cached.
func (ad Adapter) SignContract(ctx context.Context, a Account, t *Tx, c *Contract, k KeystoreSigner, prompt ContractPrompt) (Signed, error) {
	if err := ctx.Err(); err != nil {
		return Signed{}, err
	}
	if t == nil || prompt == nil || k.S == nil || ad.P == nil {
		return Signed{}, walletkit.ErrUnauthorized
	}
	owner, err := ad.P.KeystoreAccount(ctx, k.S)
	if err != nil || owner.Address != a.Address || !bytes.Equal(owner.Key, a.Key) {
		return Signed{}, walletkit.ErrUnauthorized
	}
	review, envelope, err := ad.review(a, *t, c)
	if err != nil {
		return Signed{}, err
	}
	if err = prompt(ctx, review); err != nil {
		return Signed{}, err
	}
	current, b, err := ad.review(a, *t, c)
	if err != nil || current != review || !bytes.Equal(b, envelope) {
		return Signed{}, walletkit.ErrUnauthorized
	}
	if err = ctx.Err(); err != nil {
		return Signed{}, err
	}
	sig, err := k.Sign(ctx, envelope)
	if err != nil {
		return Signed{}, err
	}
	if err = ctx.Err(); err != nil {
		return Signed{}, err
	}
	return ad.Seal(a, *t, sig)
}

func (ad Adapter) review(a Account, t Tx, c *Contract) (string, []byte, error) {
	deny := walletkit.ErrUnauthorized
	if len(t.Signature) != 0 || t.Nonce == 0 {
		return "", nil, deny
	}
	d, p, err := ad.prepare(a, t)
	if err != nil {
		return "", nil, err
	}
	b := Envelope(d, p)
	sh, _ := ad.P.entry(*t.Shard)
	fee, _ := ad.P.Quote(t)
	header := fmt.Sprintf("Network %q\nPlatform %s\nShard %d\nDomain %x / %s / %s\nAccount %s\nKey %x\nNonce %d\nTarget %x\nMethod %q\nAllowance %s\nGasLimit %d\nMinimumFee %d\nMaxFee %d\nSigning SHA256 %s\n", sh.Network, a.ChainID, *t.Shard, []byte(d.Chain), d.Purpose, d.Version, a.Address, []byte(a.Key), t.Nonce, t.To, t.Method, t.Allowance.String(), t.GasLimit, fee, t.Fee, digest(b))
	switch t.Kind {
	case KindPublish:
		pub, e := account.DecodePublish(t.Args)
		if e != nil || c != nil {
			return "", nil, deny
		}
		return "Publish\n" + header + fmt.Sprintf("Address %x\nSource SHA256 %s\nVersion %d\nCompiler %x\nRuntime %x\nSource %q", pub.Address(), digest(pub.Source), pub.Version, pub.Compiler, pub.Runtime, pub.Source), b, nil
	case KindCall:
		if c == nil || c.Shard != *t.Shard || c.At == "" || digest(c.Source) != c.Meta.SourceHash {
			return "", nil, deny
		}
		compiler, e1 := ParseAddress(c.Meta.Compiler)
		runtime, e2 := ParseAddress(c.Meta.Runtime)
		addr, e := Preview(c.Source, account.SourceConfig{Compiler: compiler, Runtime: runtime})
		if e1 != nil || e2 != nil || e != nil || addr != t.To || fmt.Sprintf("%x", addr) != c.Meta.Address {
			return "", nil, deny
		}
		f, e := c.Function(t.Method)
		if e != nil || f.View {
			return "", nil, deny
		}
		raw, e := abi.DecodeArgs(t.Args)
		if e != nil || len(raw.Args) != len(f.Inputs) {
			return "", nil, deny
		}
		params := make([]json.RawMessage, len(raw.Args))
		for i, arg := range raw.Args {
			decoder := abi.Function{Outputs: f.Inputs[i : i+1]}
			v, e := decoder.Decode(arg.Data)
			if e != nil {
				return "", nil, e
			}
			params[i], e = json.Marshal(v)
			if e != nil {
				return "", nil, e
			}
		}
		encoded, e := f.Encode(params)
		if e != nil || !bytes.Equal(encoded, t.Args) {
			return "", nil, deny
		}
		inputs, _ := json.Marshal(f.Inputs)
		values, _ := json.Marshal(params)
		return "Write\n" + header + fmt.Sprintf("Anchor %q\nSource SHA256 %s\nCompiler %x\nRuntime %x\nABI SHA256 %s\nInputs %s\nParameters %s", c.At, c.Meta.SourceHash, compiler, runtime, c.Meta.ABIHash, inputs, values), b, nil
	}
	return "", nil, deny
}

// PublishIntent binds the full W02 review to a non-payment passkey assertion.
func (ad Adapter) PublishIntent(a Account, t Tx) (passkey.Intent, error) {
	if t.Kind != KindPublish {
		return passkey.Intent{}, walletkit.ErrUnauthorized
	}
	return ad.ContractIntent(a, t, nil)
}
func (ad Adapter) ContractIntent(a Account, t Tx, c *Contract) (passkey.Intent, error) {
	review, b, e := ad.review(a, t, c)
	return passkey.Intent{ChainID: a.ChainID, Account: a.Address, Summary: review, Payload: b}, e
}

func (ad Adapter) SignPublication(ctx context.Context, a Account, t Tx, k KeystoreSigner, auth *passkey.Authorization) (Signed, error) {
	if t.Kind != KindPublish {
		return Signed{}, walletkit.ErrUnauthorized
	}
	return ad.SignReviewed(ctx, a, t, nil, k, auth)
}
func (ad Adapter) SignReviewed(ctx context.Context, a Account, t Tx, c *Contract, k KeystoreSigner, auth *passkey.Authorization) (Signed, error) {
	if k.S == nil || auth == nil || auth.SPC {
		return Signed{}, walletkit.ErrUnauthorized
	}
	owner, e := ad.P.KeystoreAccount(ctx, k.S)
	if e != nil || owner.Address != a.Address || !bytes.Equal(owner.Key, a.Key) {
		return Signed{}, walletkit.ErrUnauthorized
	}
	i, e := ad.ContractIntent(a, t, c)
	if e != nil {
		return Signed{}, e
	}
	sig, e := passkey.Guard[[]byte](k, auth).Sign(ctx, i.Payload)
	if e != nil {
		return Signed{}, e
	}
	return ad.Seal(a, t, sig)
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
