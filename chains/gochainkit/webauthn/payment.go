// Package webauthn prepares native GoChainKit payments signed by the authenticator.
package webauthn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	capasset "github.com/lengzhao/GoChainKit/cap/asset"
	query "github.com/lengzhao/GoChainKit/cap/query/account"
	"github.com/lengzhao/GoChainKit/client/gateway"
	"github.com/lengzhao/GoChainKit/common/asset"
	wallet "github.com/lengzhao/GoChainKit/wallet/account"
	"github.com/lengzhao/WalletKit/passkey"
)

// PublicKey decodes a COSE ES256 payment key and checks the curve point.
func PublicKey(cose []byte) ([]byte, error) {
	var k struct {
		Type  int    `cbor:"1,keyasint"`
		Alg   int    `cbor:"3,keyasint"`
		Curve int    `cbor:"-1,keyasint"`
		X     []byte `cbor:"-2,keyasint"`
		Y     []byte `cbor:"-3,keyasint"`
	}
	if cbor.Unmarshal(cose, &k) != nil || k.Type != 2 || k.Alg != -7 || k.Curve != 1 || len(k.X) != 32 || len(k.Y) != 32 {
		return nil, errors.New("ES256 payment credential required")
	}
	pub := append(append([]byte{4}, k.X...), k.Y...)
	_, e := wallet.SPCAddress(pub)
	return pub, e
}

type Prepared struct {
	Payment wallet.SPCPayment
	Nonce   uint64
	Chain   string
}

// PrepareRootTransfer prepares a local transfer on the root shard.
func PrepareRootTransfer(ctx context.Context, gw *gateway.Gateway, pub []byte, recipient, value string) (Prepared, error) {
	return PrepareTransfer(ctx, gw, 1, pub, recipient, value)
}

// PrepareTransfer uses only the executing shard for fees, nonce, balance and chain binding.
func PrepareTransfer(ctx context.Context, gw *gateway.Gateway, shard uint64, pub []byte, recipient, value string) (Prepared, error) {
	if shard == 0 {
		return Prepared{}, errors.New("missing transfer shard")
	}
	addr, e := wallet.SPCAddress(pub)
	if e != nil {
		return Prepared{}, e
	}
	to, e := asset.ParseAddress(recipient)
	if e != nil || to == addr {
		return Prepared{}, errors.New("invalid recipient")
	}
	amount, e := capasset.ParseCoins(value)
	if e != nil || amount.IsZero() {
		return Prepared{}, errors.New("invalid amount")
	}
	platform, e := gw.SigningPlatform(ctx, shard)
	if e != nil {
		return Prepared{}, e
	}
	state, e := gw.Account(ctx, shard, addr)
	if e != nil {
		return Prepared{}, e
	}
	if state.Nonce == ^uint64(0) {
		return Prepared{}, errors.New("nonce exhausted")
	}
	nonce := state.Nonce + 1
	pay, e := wallet.PrepareSPC(platform, shard, nonce, pub, to, amount)
	if e != nil {
		return Prepared{}, e
	}
	if pay.Currency != "GCK" || pay.Value != amount.Coins() {
		return Prepared{}, errors.New("incompatible SPC display")
	}
	total, e := amount.Add(pay.Fee)
	if e != nil || state.Balance.Less(total) {
		return Prepared{}, errors.New("insufficient balance including fee")
	}

	return Prepared{Payment: pay, Nonce: nonce, Chain: fmt.Sprintf("%x", platform.ChainID(shard))}, nil
}
func stringID(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Finish validates the selected credential and completes the native chain proof.
func Finish(payment wallet.SPCPayment, id, credential []byte) (query.Signed, error) {
	var a struct {
		ID, RawID, Type string
		Response        struct{ AuthenticatorData, ClientDataJSON, Signature protocol.URLEncodedBase64 }
	}
	if len(id) == 0 || json.Unmarshal(credential, &a) != nil || a.Type != "public-key" || a.ID != stringID(id) || a.RawID != a.ID {
		return query.Signed{}, errors.New("wrong credential")
	}
	r := a.Response
	return payment.Finish(r.AuthenticatorData, r.ClientDataJSON, r.Signature)
}

// PaymentRequest builds the browser request for the localhost GCK payment profile.
func PaymentRequest(pay wallet.SPCPayment, id []byte) *passkey.PaymentRequest {
	return &passkey.PaymentRequest{
		CredentialIDs: []string{stringID(id)}, Challenge: stringID(pay.Challenge),
		RPID: "localhost", PayeeName: pay.PayeeName, Timeout: 90000,
		Instrument: passkey.PaymentInstrument{DisplayName: pay.InstrumentName, Icon: pay.InstrumentIcon, IconMustBeShown: true},
		Total:      passkey.PaymentAmount{Currency: pay.Currency, Value: pay.Value},
	}
}
