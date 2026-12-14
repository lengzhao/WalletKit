package solana

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	walletkit "github.com/lengzhao/WalletKit"
)

// CAIP-2 chain IDs (genesis hash prefix), as used by Wallet Standard.
const (
	Mainnet = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
	Devnet  = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"
	Testnet = "solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z"
)

// Account is a Solana account whose trusted key is its address.
type Account = walletkit.Account[PublicKey]

// NewAccount returns the account for key on chainID.
func NewAccount(chainID string, key PublicKey) Account {
	return Account{ChainID: chainID, Address: key.String(), Key: key}
}

// Adapter signs transaction messages on one cluster. The proof is the raw
// 64-byte Ed25519 signature, so ed25519mem.Signer and passkey.Guard work
// unchanged.
//
// A Solana message does not name its cluster; the recent blockhash binds it.
// Fetch the blockhash from a Client whose ChainID matches the adapter.
type Adapter struct{ ChainID string }

var _ walletkit.Adapter[*Message, PublicKey, []byte] = Adapter{}

// SigningBytes returns the serialized message after checking that account
// belongs to this cluster and is one of the message's required signers.
func (a Adapter) SigningBytes(acc Account, m *Message) ([]byte, error) {
	if err := checkAccount(a.ChainID, acc); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("nil message")
	}
	b, err := m.Marshal()
	if err != nil {
		return nil, err
	}
	if m.SignerIndex(acc.Key) < 0 {
		return nil, fmt.Errorf("%s is not a signer of this message", acc.Address)
	}
	return b, nil
}

// Verify rebuilds the message bytes and checks sig against the account key.
func (a Adapter) Verify(acc Account, m *Message, sig []byte) error {
	b, err := a.SigningBytes(acc, m)
	if err != nil {
		return err
	}
	return verify(acc.Key, b, sig)
}

// VerifySigned checks a transaction returned by an external wallet such as
// Phantom: its message must be byte-for-byte the one that was requested and
// it must carry a valid signature from acc. Other signature slots are left
// as returned. Errors wrap walletkit.ErrInvalidProof.
func (a Adapter) VerifySigned(acc Account, want *Message, signed []byte) (*Transaction, error) {
	wantBytes, err := a.SigningBytes(acc, want)
	if err != nil {
		return nil, err
	}
	tx, err := ParseTransaction(signed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err)
	}
	got, err := tx.Message.Marshal()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err)
	}
	if !bytes.Equal(got, wantBytes) {
		return nil, fmt.Errorf("%w: wallet returned a different message", walletkit.ErrInvalidProof)
	}
	if err := verify(acc.Key, got, tx.Signatures[tx.Message.SignerIndex(acc.Key)][:]); err != nil {
		return nil, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err)
	}
	return tx, nil
}

// TextAdapter verifies off-chain messages signed with Phantom signMessage,
// which signs the raw bytes. It refuses text that decodes as a transaction
// message so a text signature can never authorize a transaction.
type TextAdapter struct{ ChainID string }

var _ walletkit.Adapter[string, PublicKey, []byte] = TextAdapter{}

func (a TextAdapter) SigningBytes(acc Account, text string) ([]byte, error) {
	if err := checkAccount(a.ChainID, acc); err != nil {
		return nil, err
	}
	if text == "" || !utf8.ValidString(text) {
		return nil, errors.New("text must be non-empty UTF-8")
	}
	if _, err := ParseMessage([]byte(text)); err == nil {
		return nil, errors.New("text decodes as a transaction message")
	}
	return []byte(text), nil
}

func (a TextAdapter) Verify(acc Account, text string, sig []byte) error {
	b, err := a.SigningBytes(acc, text)
	if err != nil {
		return err
	}
	return verify(acc.Key, b, sig)
}

func checkAccount(chainID string, acc Account) error {
	if chainID == "" || acc.ChainID != chainID {
		return fmt.Errorf("account chain %q does not match adapter chain %q", acc.ChainID, chainID)
	}
	if acc.Address != acc.Key.String() {
		return fmt.Errorf("address %q does not match account key", acc.Address)
	}
	return nil
}

// WalletError classifies an error raised by Phantom or another Wallet
// Standard wallet in the browser. User rejection (EIP-1193 code 4001) wraps
// walletkit.ErrRejected.
func WalletError(code int, message string) error {
	if code == 4001 || strings.Contains(strings.ToLower(message), "user rejected") {
		return fmt.Errorf("%w: wallet: %s", walletkit.ErrRejected, message)
	}
	return fmt.Errorf("wallet error %d: %s", code, message)
}
