package gochainkit

import (
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/lengzhao/WalletKit/passkey"

	"github.com/lengzhao/GoChainKit/model/account"
)

// Display configures how a transfer appears in a Secure Payment Confirmation
// dialog.
type Display struct {
	// Unit is the 3-letter code shown next to amounts. GoChainKit amounts
	// are integers in the platform's base unit and are shown unscaled, so
	// Unit must name that base unit, never a fiat currency.
	Unit string
	// Icon is the absolute URL of the instrument icon.
	Icon string
}

// PaymentIntent returns the passkey intent that approves t with SPC: the
// signing envelope (executing chain, shards, fee, nonce, amount, recipient),
// and the display the browser shows natively:
//
//   - payee: the full hex recipient address (64 characters, no nickname);
//   - total: the amount in base units, as Unit;
//   - instrument: executing → destination shard, fee and nonce.
//
// The executing chain ID and signing domain are bound by the signature only.
// Contract deployment and calls cannot be shown unambiguously (code, input
// and gas are not payment fields) and are refused.
func (ad Adapter) PaymentIntent(a Account, t Tx, d Display) (passkey.Intent, error) {
	if t.Kind != account.KindTransfer && t.Kind != account.KindXTransfer {
		return passkey.Intent{}, fmt.Errorf("gochainkit: kind %d cannot be shown in a payment confirmation; only transfers can", t.Kind)
	}
	payload, err := ad.SigningBytes(a, t)
	if err != nil {
		return passkey.Intent{}, err
	}
	src := *t.Shard
	dst := src
	if t.DstShard != nil {
		dst = *t.DstShard
	}
	to := hex.EncodeToString(t.To[:])
	amount := strconv.FormatUint(t.Amount, 10)
	instrument := fmt.Sprintf("GoChainKit shard %d → shard %d · fee %d %s · nonce %d", src, dst, t.Fee, d.Unit, t.Nonce)
	return passkey.Intent{
		ChainID: a.ChainID,
		Account: a.Address,
		Payload: payload,
		Summary: fmt.Sprintf("Send %s %s from %s to %s; %s", amount, d.Unit, a.Address, to, instrument),
		Payment: &passkey.PaymentDisplay{
			PayeeName:      to,
			Currency:       d.Unit,
			Value:          amount,
			InstrumentName: instrument,
			InstrumentIcon: d.Icon,
		},
	}, nil
}
