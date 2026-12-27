package gochainkit

import (
	"errors"
	"github.com/lengzhao/GoChainKit/cap/asset"
	"github.com/lengzhao/GoChainKit/model/account"
	"github.com/lengzhao/GoChainKit/model/execution"
	"github.com/lengzhao/GoChainKit/model/system"
)

const (
	KindTransfer = iota + 1
	KindXTransfer
	KindPublish
	KindCall
)

// Tx is a wallet intent. Only the canonical account.Transaction is signed and submitted.
type Tx struct {
	Kind                         int
	Allowance                    asset.Amount
	Shard, DstShard              *uint64
	Nonce, Amount, Fee, GasLimit uint64
	To                           asset.Address
	Method                       string
	Args, PublicKey, Signature   []byte
}

func (t Tx) Transaction() (account.Transaction, error) {
	if t.Kind != KindCall && !t.Allowance.IsZero() {
		return account.Transaction{}, errors.New("allowance requires Write")
	}
	c := account.Call{Contract: t.To, Method: t.Method, Args: t.Args, GasLimit: t.GasLimit}
	if (t.Kind == KindXTransfer) != (t.DstShard != nil) {
		return account.Transaction{}, errors.New("invalid destination")
	}
	switch t.Kind {
	case KindTransfer, KindXTransfer:
		if t.Method != "" || len(t.Args) != 0 || t.GasLimit != 0 {
			return account.Transaction{}, errors.New("unexpected transfer fields")
		}
		if t.DstShard == nil {
			c = account.TransferCall(t.To, asset.Units(t.Amount))
		} else {
			if t.Shard != nil && *t.Shard == *t.DstShard {
				return account.Transaction{}, errors.New("transfer to own shard")
			}
			c = system.CrossShard.MustCall("Transfer", system.TransferArgs{DstShard: *t.DstShard, To: t.To, Amount: asset.Units(t.Amount)})
		}
	case KindCall, KindPublish:
		if t.Amount != 0 || t.GasLimit == 0 || (t.Kind == KindCall && system.IsSystemAddress(t.To)) || (t.Kind == KindPublish && (t.To != system.ContractManager.Address() || t.Method != "Publish")) {
			return account.Transaction{}, errors.New("invalid contract call")
		}
	default:
		return account.Transaction{}, errors.New("invalid kind")
	}
	v, e := account.NewCall(t.Shard, t.Nonce, asset.Units(t.Fee), c)
	// Match the native wallet: the system contract may debit exactly
	// the amount shown for this cross-shard transfer.
	if t.Kind == KindXTransfer {
		v.Allowance = asset.Units(t.Amount)
	} else if t.Kind == KindCall {
		v.Allowance = t.Allowance
	}
	v.PublicKey = t.PublicKey
	v.Signature = t.Signature
	return v, e
}
func (t Tx) SigningPayload() ([]byte, error) {
	v, e := t.Transaction()
	if e != nil {
		return nil, e
	}
	return v.SigningPayload()
}
func fromWire(v account.Transaction) (Tx, error) {
	fee, ok := v.MaxFee.Uint64()
	if !ok || (!v.Allowance.IsZero() && (v.IsTransfer() || v.IsPublish())) {
		return Tx{}, errors.New("unsupported fee or allowance")
	}
	t := Tx{Allowance: v.Allowance, Shard: v.Shard, Nonce: v.Nonce, Fee: fee, PublicKey: v.PublicKey, Signature: v.Signature, Kind: KindCall, To: v.Contract, Method: v.Method, Args: v.Args, GasLimit: v.GasLimit}
	if v.IsPublish() {
		t.Kind = KindPublish
	}
	if v.IsTransfer() || v.CrossTransfer() {
		x, e := system.Decode(execution.Metadata{}, v.Call)
		if e != nil {
			return Tx{}, e
		}
		t.Method, t.Args, t.GasLimit = "", nil, 0
		switch a := x.Args.(type) {
		case *system.Transfer:
			t.Kind = KindTransfer
			t.To = a.To
			t.Amount, ok = a.Amount.Uint64()
		case *system.TransferArgs:
			if v.Allowance != a.Amount {
				return Tx{}, errors.New("cross-shard allowance must match transfer amount")
			}
			t.Allowance = asset.Amount{} // derived from Amount when re-encoding
			t.Kind = KindXTransfer
			t.To = a.To
			t.DstShard = &a.DstShard
			t.Amount, ok = a.Amount.Uint64()
		default:
			ok = false
		}
		if !ok {
			return Tx{}, errors.New("unsupported transfer")
		}
	}
	return t, nil
}
