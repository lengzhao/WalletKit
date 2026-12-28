//go:build spccontracts

package main

import (
	"context"

	query "github.com/lengzhao/GoChainKit/cap/query/account"
	"github.com/lengzhao/GoChainKit/client/gateway"
	"github.com/lengzhao/GoChainKit/model/account"
	wallet "github.com/lengzhao/GoChainKit/wallet/account"
)

const contractSupport = true

func prepareContract(p *query.Platform, tx account.Transaction) (wallet.SPCPayment, account.Transaction, error) {
	pay, err := wallet.PrepareSPCTransaction(p, tx)
	if err != nil {
		return wallet.SPCPayment{}, account.Transaction{}, err
	}
	return pay, pay.Transaction(), nil
}

func submit(ctx context.Context, gw *gateway.Gateway, tx query.Signed) (gateway.Admission, error) {
	return gw.SubmitWithLookup(ctx, tx)
}
