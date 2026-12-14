package evm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"

	walletkit "github.com/lengzhao/WalletKit"
)

// Backend is the JSON-RPC subset WalletKit uses. *ethclient.Client and the
// go-ethereum simulated backend client implement it.
type Backend interface {
	ethereum.ChainIDReader
	ethereum.ChainReader
	ethereum.PendingStateReader
	ethereum.GasEstimator
	ethereum.GasPricer1559
	ethereum.TransactionReader
	ethereum.TransactionSender
}

// ErrReverted means the transaction was mined but its execution failed.
var ErrReverted = errors.New("evm: transaction reverted")

// Prepare builds an unsigned EIP-1559 transaction from a using the pending
// nonce, the suggested priority fee, maxFeePerGas = 2·baseFee + tip and an
// estimated gas limit. Callers may adjust the fields before signing.
func Prepare(ctx context.Context, b Backend, a Account, to *common.Address, value *big.Int, data []byte) (*types.DynamicFeeTx, error) {
	chainID, err := checkBackend(ctx, b, a)
	if err != nil {
		return nil, err
	}
	if value == nil {
		value = new(big.Int)
	}
	nonce, err := b.PendingNonceAt(ctx, a.Key)
	if err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	tip, err := b.SuggestGasTipCap(ctx)
	if err != nil {
		return nil, fmt.Errorf("priority fee: %w", err)
	}
	head, err := b.HeaderByNumber(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("latest header: %w", err)
	}
	if head.BaseFee == nil {
		return nil, errors.New("chain has no EIP-1559 base fee")
	}
	feeCap := new(big.Int).Add(new(big.Int).Mul(head.BaseFee, big.NewInt(2)), tip)
	gas, err := b.EstimateGas(ctx, ethereum.CallMsg{
		From: a.Key, To: to, GasTipCap: tip, GasFeeCap: feeCap, Value: value, Data: data,
	})
	if err != nil {
		return nil, fmt.Errorf("estimate gas: %w", err)
	}
	return &types.DynamicFeeTx{
		ChainID: chainID, Nonce: nonce, GasTipCap: tip, GasFeeCap: feeCap, Gas: gas,
		To: to, Value: new(big.Int).Set(value), Data: bytes.Clone(data),
	}, nil
}

// Broadcast verifies sig against a and tx, then submits the signed
// transaction. It refuses backends serving a different chain.
func Broadcast(ctx context.Context, b Backend, a Account, tx *types.DynamicFeeTx, sig []byte) (common.Hash, error) {
	if _, err := checkBackend(ctx, b, a); err != nil {
		return common.Hash{}, err
	}
	signed, err := SignedTx(a, tx, sig)
	if err != nil {
		return common.Hash{}, err
	}
	if err := b.SendTransaction(ctx, signed); err != nil {
		return common.Hash{}, fmt.Errorf("send transaction: %w", err)
	}
	return signed.Hash(), nil
}

// WaitReceipt polls for the receipt of hash every interval until it is mined
// or ctx ends. "Not found" and geth's transient "transaction indexing is in
// progress" keep polling; other RPC errors are returned. A mined but failed transaction returns the receipt and
// ErrReverted.
func WaitReceipt(ctx context.Context, b Backend, hash common.Hash, interval time.Duration) (*types.Receipt, error) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		r, err := b.TransactionReceipt(ctx, hash)
		switch {
		case err != nil && ctxDone(ctx) != nil:
			return nil, ctxDone(ctx)
		case err == nil && r.TxHash != hash:
			return nil, fmt.Errorf("receipt %s: node returned receipt for %s", hash.Hex(), r.TxHash.Hex())
		case err == nil && r.Status == types.ReceiptStatusSuccessful:
			return r, nil
		case err == nil:
			return r, fmt.Errorf("%w: %s in block %v", ErrReverted, hash.Hex(), r.BlockNumber)
		case !errors.Is(err, ethereum.NotFound) && !strings.Contains(err.Error(), "indexing is in progress"):
			return nil, fmt.Errorf("receipt %s: %w", hash.Hex(), err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

// ctxDone reports ctx's error, treating a passed deadline as expired: RPC
// transports may fail on the deadline before ctx.Err is set.
func ctxDone(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
		return context.DeadlineExceeded
	}
	return nil
}

// VerifySent checks a transaction that an external wallet signed and
// broadcast itself (MetaMask eth_sendTransaction; MetaMask does not support
// eth_signTransaction). It fetches hash and requires sender, chain,
// recipient, value, calldata and access list to equal want, and the nonce to
// be at least want.Nonce. Fees and a higher nonce may differ because the
// wallet chooses them. A mismatch wraps ErrInvalidProof; it detects, but
// cannot undo, a substituted transaction.
//
// Set want.Nonce to the account's pending nonce when the request is created
// (Prepare does) so transactions mined earlier are rejected. VerifySent is
// stateless: two requests for the same payment accept the same hash, so
// callers that credit payments must record which hashes they consumed.
func VerifySent(ctx context.Context, b Backend, a Account, want *types.DynamicFeeTx, hash common.Hash) (*types.Transaction, error) {
	chainID, err := checkBackend(ctx, b, a)
	if err != nil {
		return nil, err
	}
	if err := checkTx(chainID, withGas(want)); err != nil {
		return nil, err
	}
	tx, _, err := b.TransactionByHash(ctx, hash)
	if err != nil {
		return nil, fmt.Errorf("transaction %s: %w", hash.Hex(), err)
	}
	if tx.Hash() != hash {
		return nil, fmt.Errorf("%w: node returned transaction %s for %s", walletkit.ErrInvalidProof, tx.Hash().Hex(), hash.Hex())
	}
	if err := matchSent(chainID, a, want, tx); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", walletkit.ErrInvalidProof, hash.Hex(), err)
	}
	return tx, nil
}

// withGas lets VerifySent accept an expected transaction whose fee fields
// were left for the wallet to fill in.
func withGas(tx *types.DynamicFeeTx) *types.DynamicFeeTx {
	if tx == nil {
		return nil
	}
	c := *tx
	if c.GasTipCap == nil {
		c.GasTipCap = new(big.Int)
	}
	if c.GasFeeCap == nil {
		c.GasFeeCap = new(big.Int).Set(c.GasTipCap)
	}
	if c.Gas == 0 {
		c.Gas = 1
	}
	return &c
}

func matchSent(chainID *big.Int, a Account, want *types.DynamicFeeTx, got *types.Transaction) error {
	if got.ChainId().Cmp(chainID) != 0 {
		return fmt.Errorf("chain ID %v, want %v", got.ChainId(), chainID)
	}
	from, err := types.Sender(types.LatestSignerForChainID(chainID), got)
	if err != nil {
		return err
	}
	switch {
	case from != a.Key:
		return fmt.Errorf("sent by %s, want %s", from.Hex(), a.Key.Hex())
	case got.Nonce() < want.Nonce:
		return fmt.Errorf("nonce %d predates the request (want ≥ %d)", got.Nonce(), want.Nonce)
	case !sameTo(got.To(), want.To):
		return fmt.Errorf("recipient %v, want %v", got.To(), want.To)
	case got.Value().Cmp(want.Value) != 0:
		return fmt.Errorf("value %v, want %v", got.Value(), want.Value)
	case !bytes.Equal(got.Data(), want.Data):
		return errors.New("calldata differs")
	case len(got.AccessList()) != 0 || len(want.AccessList) != 0:
		if fmt.Sprint(got.AccessList()) != fmt.Sprint(want.AccessList) {
			return errors.New("access list differs")
		}
	}
	return nil
}

func sameTo(a, b *common.Address) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func checkBackend(ctx context.Context, b Backend, a Account) (*big.Int, error) {
	want, err := accountChain(a)
	if err != nil {
		return nil, err
	}
	got, err := b.ChainID(ctx)
	if err != nil {
		return nil, fmt.Errorf("chain ID: %w", err)
	}
	if got.Cmp(want) != 0 {
		return nil, fmt.Errorf("RPC serves chain %v, account is on %v", got, want)
	}
	return want, nil
}

// SendTransactionParams returns the eth_sendTransaction parameter object for
// tx sent from a. Nonce is omitted so the wallet tracks it.
func SendTransactionParams(a Account, tx *types.DynamicFeeTx) map[string]any {
	p := map[string]any{
		"from":    a.Key.Hex(),
		"value":   hexutil.EncodeBig(orZero(tx.Value)),
		"chainId": hexutil.EncodeBig(orZero(tx.ChainID)),
	}
	if tx.To != nil {
		p["to"] = tx.To.Hex()
	}
	if len(tx.Data) > 0 {
		p["data"] = hexutil.Encode(tx.Data)
	}
	if tx.Gas != 0 {
		p["gas"] = hexutil.EncodeUint64(tx.Gas)
	}
	if tx.GasFeeCap != nil {
		p["maxFeePerGas"] = hexutil.EncodeBig(tx.GasFeeCap)
	}
	if tx.GasTipCap != nil {
		p["maxPriorityFeePerGas"] = hexutil.EncodeBig(tx.GasTipCap)
	}
	return p
}

func orZero(v *big.Int) *big.Int {
	if v == nil {
		return new(big.Int)
	}
	return v
}

// ProviderError is an EIP-1193 provider error returned by a browser wallet.
type ProviderError struct {
	Code    int
	Message string
}

func (e *ProviderError) Error() string {
	return fmt.Sprintf("wallet error %d: %s", e.Code, e.Message)
}

// Unwrap classifies the error: 4001 (user rejected) is walletkit.ErrRejected,
// 4100 (unauthorized account or method) is walletkit.ErrUnauthorized.
func (e *ProviderError) Unwrap() error {
	switch e.Code {
	case 4001:
		return walletkit.ErrRejected
	case 4100:
		return walletkit.ErrUnauthorized
	}
	return nil
}

// WalletError converts an EIP-1193 error reported by the browser.
func WalletError(code int, message string) error { return &ProviderError{Code: code, Message: message} }
