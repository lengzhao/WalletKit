package evm_test

import (
	"context"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/ethclient/simulated"
	"github.com/ethereum/go-ethereum/params"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/evm"
)

// simChain is a local in-process chain (chain ID 1337) with funded alice.
func simChain(t *testing.T) (*simulated.Backend, *evm.KeySigner, evm.Account) {
	t.Helper()
	signer, _ := newSigner(t, "alice")
	b := simulated.NewBackend(types.GenesisAlloc{signer.Address(): {Balance: big.NewInt(params.Ether)}})
	t.Cleanup(func() { b.Close() })
	id, err := b.Client().ChainID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return b, signer, evm.NewAccount(id.Uint64(), signer.Address())
}

func TestBroadcastAndReceipt(t *testing.T) {
	b, signer, acct := simChain(t)
	to := common.HexToAddress("0x000000000000000000000000000000000000dEaD")
	tx, err := evm.Prepare(ctx, b.Client(), acct, &to, big.NewInt(12345), nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := walletkit.Sign(ctx, evm.TxAdapter{}, acct, tx, signer)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := evm.Broadcast(ctx, b.Client(), acct, tx, sig)
	if err != nil {
		t.Fatal(err)
	}
	b.Commit()
	r, err := evm.WaitReceipt(ctx, b.Client(), hash, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if r.TxHash != hash || r.BlockNumber.Sign() <= 0 {
		t.Fatalf("receipt %+v", r)
	}
	if bal, _ := b.Client().BalanceAt(ctx, to, nil); bal.Cmp(big.NewInt(12345)) != 0 {
		t.Fatalf("recipient balance %v", bal)
	}

	// The same flow as MetaMask eth_sendTransaction: the wallet signs and
	// sends, the server checks the mined transaction against its request.
	if _, err := evm.VerifySent(ctx, b.Client(), acct, tx, hash); err != nil {
		t.Fatal(err)
	}
	changed := *tx
	changed.Value = big.NewInt(1)
	if _, err := evm.VerifySent(ctx, b.Client(), acct, &changed, hash); !errors.Is(err, walletkit.ErrInvalidProof) {
		t.Fatalf("VerifySent accepted a different value: %v", err)
	}
	_, mallory := newSigner(t, "mallory")
	mallory.ChainID = acct.ChainID
	if _, err := evm.VerifySent(ctx, b.Client(), mallory, tx, hash); !errors.Is(err, walletkit.ErrInvalidProof) {
		t.Fatalf("VerifySent accepted another sender: %v", err)
	}
	later := *tx
	later.Nonce++ // a request created after this transaction was sent
	if _, err := evm.VerifySent(ctx, b.Client(), acct, &later, hash); !errors.Is(err, walletkit.ErrInvalidProof) {
		t.Fatalf("VerifySent accepted a transaction older than the request: %v", err)
	}
	unpriced := &types.DynamicFeeTx{ChainID: tx.ChainID, To: tx.To, Value: tx.Value}
	if _, err := evm.VerifySent(ctx, b.Client(), acct, unpriced, hash); err != nil {
		t.Fatalf("VerifySent without wallet-chosen fees: %v", err)
	}
}

func TestBroadcastRejections(t *testing.T) {
	b, signer, acct := simChain(t)
	to := common.HexToAddress("0x000000000000000000000000000000000000dEaD")
	tx, err := evm.Prepare(ctx, b.Client(), acct, &to, big.NewInt(1), nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := walletkit.Sign(ctx, evm.TxAdapter{}, acct, tx, signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("wrong_rpc_chain", func(t *testing.T) {
		sepolia := evm.NewAccount(evm.SepoliaChainID, acct.Key)
		if _, err := evm.Broadcast(ctx, b.Client(), sepolia, tx, sig); err == nil {
			t.Fatal("broadcast a Sepolia account to a chain-1337 RPC")
		}
	})
	t.Run("tampered", func(t *testing.T) {
		changed := *tx
		changed.Value = big.NewInt(2)
		if _, err := evm.Broadcast(ctx, b.Client(), acct, &changed, sig); !errors.Is(err, walletkit.ErrInvalidProof) {
			t.Fatalf("want ErrInvalidProof, got %v", err)
		}
	})
	t.Run("receipt_timeout", func(t *testing.T) {
		c, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		if _, err := evm.WaitReceipt(c, b.Client(), common.Hash{1}, 10*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("want deadline, got %v", err)
		}
	})
}

func TestRevertedReceipt(t *testing.T) {
	b, signer, acct := simChain(t)
	// Init code 0xfe (INVALID) makes the creation fail.
	tx := &types.DynamicFeeTx{
		ChainID: big.NewInt(1337), GasTipCap: big.NewInt(params.GWei), GasFeeCap: big.NewInt(10 * params.GWei),
		Gas: 100_000, Value: new(big.Int), Data: []byte{0xfe},
	}
	sig, err := walletkit.Sign(ctx, evm.TxAdapter{}, acct, tx, signer)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := evm.Broadcast(ctx, b.Client(), acct, tx, sig)
	if err != nil {
		t.Fatal(err)
	}
	b.Commit()
	r, err := evm.WaitReceipt(ctx, b.Client(), hash, 10*time.Millisecond)
	if !errors.Is(err, evm.ErrReverted) || r == nil {
		t.Fatalf("want ErrReverted with receipt, got %v", err)
	}
}

// TestSepolia broadcasts a zero-value self transfer on Sepolia and waits for
// its receipt. Enable with
//
//	WALLETKIT_SEPOLIA_RPC=https://... WALLETKIT_SEPOLIA_KEY=<hex private key> go test -run TestSepolia -v ./chains/evm
//
// The key's account needs a little Sepolia ETH for gas.
func TestSepolia(t *testing.T) {
	url, keyHex := os.Getenv("WALLETKIT_SEPOLIA_RPC"), os.Getenv("WALLETKIT_SEPOLIA_KEY")
	if url == "" || keyHex == "" {
		t.Skip("set WALLETKIT_SEPOLIA_RPC and WALLETKIT_SEPOLIA_KEY to run against Sepolia")
	}
	key, err := crypto.HexToECDSA(keyHex)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := evm.NewKeySigner(key)
	if err != nil {
		t.Fatal(err)
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	client, err := ethclient.DialContext(c, url)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	acct := evm.NewAccount(evm.SepoliaChainID, signer.Address())
	self := signer.Address()
	tx, err := evm.Prepare(c, client, acct, &self, new(big.Int), nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := walletkit.Sign(c, evm.TxAdapter{}, acct, tx, signer)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := evm.Broadcast(c, client, acct, tx, sig)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("sent https://sepolia.etherscan.io/tx/%s", hash.Hex())
	r, err := evm.WaitReceipt(c, client, hash, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := evm.VerifySent(c, client, acct, tx, hash); err != nil {
		t.Fatal(err)
	}
	t.Logf("mined in block %v, gas used %d", r.BlockNumber, r.GasUsed)
}
