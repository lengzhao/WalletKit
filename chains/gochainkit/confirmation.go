package gochainkit

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"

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
	reviewer, ok := t.operation().(contractReview)
	if !ok {
		return "", nil, deny
	}
	text, err := reviewer.review(t, c, header)
	if err != nil {
		return "", nil, err
	}
	return text, b, nil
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
