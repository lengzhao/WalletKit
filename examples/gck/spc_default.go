//go:build !spccontracts

package main

import (
	"context"
	"errors"

	query "github.com/lengzhao/GoChainKit/cap/query/account"
	"github.com/lengzhao/GoChainKit/client/gateway"
	"github.com/lengzhao/GoChainKit/model/account"
	wallet "github.com/lengzhao/GoChainKit/wallet/account"
)

// GoChainKit v0.2.0 only supports native SPC transfers.
const contractSupport = false

func prepareContract(*query.Platform, account.Transaction) (wallet.SPCPayment, account.Transaction, error) {
	return wallet.SPCPayment{}, account.Transaction{}, errors.New("contract SPC requires a paired spccontracts build")
}
func submit(ctx context.Context, gw *gateway.Gateway, tx query.Signed) (gateway.Admission, error) {
	return gw.Submit(ctx, tx)
}
