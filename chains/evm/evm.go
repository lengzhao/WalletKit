// Package evm adapts Ethereum-compatible chains to walletkit: EIP-1559
// transactions, EIP-712 typed data and personal_sign messages.
//
// Signing bytes are the keccak-256 preimages defined by each standard:
//
//	transaction  0x02 ‖ rlp([chainId, nonce, tip, feeCap, gas, to, value, data, accessList])
//	typed data   0x19 0x01 ‖ domainSeparator ‖ hashStruct(message)
//	personal     "\x19Ethereum Signed Message:\n" ‖ len(message) ‖ message
//
// Signers hash the bytes with keccak-256 and return a 65-byte secp256k1
// signature r ‖ s ‖ v. Verify accepts v in {0, 1} or {27, 28} (wallets return
// the latter), rejects high-s signatures and compares the recovered address
// with the account.
package evm

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"

	walletkit "github.com/lengzhao/WalletKit"
)

// SepoliaChainID is the EIP-155 chain ID of the Sepolia testnet.
const SepoliaChainID = 11155111

// SignatureLength is the size of r ‖ s ‖ v.
const SignatureLength = crypto.SignatureLength

// Account is an EVM externally owned account. ChainID is a CAIP-2 identifier
// ("eip155:11155111"), Address the 0x-prefixed hex address and Key the same
// address, which Verify compares against the recovered signer.
type Account = walletkit.Account[common.Address]

// NewAccount returns the account of addr on the given EIP-155 chain.
func NewAccount(chainID uint64, addr common.Address) Account {
	return Account{ChainID: CAIP2(chainID), Address: addr.Hex(), Key: addr}
}

// CAIP2 formats an EIP-155 chain ID as a CAIP-2 chain identifier.
func CAIP2(chainID uint64) string { return "eip155:" + strconv.FormatUint(chainID, 10) }

// accountChain validates a and returns its EIP-155 chain ID.
func accountChain(a Account) (*big.Int, error) {
	rest, ok := strings.CutPrefix(a.ChainID, "eip155:")
	if !ok {
		return nil, fmt.Errorf("chain %q is not an eip155 chain", a.ChainID)
	}
	id, err := strconv.ParseUint(rest, 10, 64)
	if err != nil || id == 0 || CAIP2(id) != a.ChainID {
		return nil, fmt.Errorf("invalid chain %q", a.ChainID)
	}
	if a.Key == (common.Address{}) {
		return nil, errors.New("account key is the zero address")
	}
	if !common.IsHexAddress(a.Address) || common.HexToAddress(a.Address) != a.Key {
		return nil, fmt.Errorf("account address %q does not match key %s", a.Address, a.Key.Hex())
	}
	return new(big.Int).SetUint64(id), nil
}

// TxAdapter signs EIP-1559 (type 2) transactions. The transaction's ChainID
// must equal the account chain and its V, R, S must be unset.
type TxAdapter struct{}

func (TxAdapter) SigningBytes(a Account, tx *types.DynamicFeeTx) ([]byte, error) {
	chainID, err := accountChain(a)
	if err != nil {
		return nil, err
	}
	if err := checkTx(chainID, tx); err != nil {
		return nil, err
	}
	enc, err := rlp.EncodeToBytes([]any{
		tx.ChainID, tx.Nonce, tx.GasTipCap, tx.GasFeeCap, tx.Gas, tx.To, tx.Value, tx.Data, tx.AccessList,
	})
	if err != nil {
		return nil, err
	}
	return append([]byte{types.DynamicFeeTxType}, enc...), nil
}

func (t TxAdapter) Verify(a Account, tx *types.DynamicFeeTx, sig []byte) error {
	b, err := t.SigningBytes(a, tx)
	if err != nil {
		return err
	}
	return verify(a.Key, b, sig)
}

func checkTx(chainID *big.Int, tx *types.DynamicFeeTx) error {
	switch {
	case tx == nil:
		return errors.New("nil transaction")
	case tx.ChainID == nil || tx.ChainID.Cmp(chainID) != 0:
		return fmt.Errorf("transaction chain ID %v does not match account chain %v", tx.ChainID, chainID)
	case tx.GasTipCap == nil || tx.GasFeeCap == nil || tx.Value == nil:
		return errors.New("transaction fee caps and value are required")
	case tx.GasTipCap.Sign() < 0 || tx.GasFeeCap.Sign() < 0 || tx.Value.Sign() < 0:
		return errors.New("negative transaction amount")
	case tx.GasTipCap.BitLen() > 256 || tx.GasFeeCap.BitLen() > 256 || tx.Value.BitLen() > 256:
		return errors.New("transaction amount exceeds 256 bits")
	case tx.GasFeeCap.Cmp(tx.GasTipCap) < 0:
		return errors.New("max fee per gas is below max priority fee")
	case tx.Gas == 0:
		return errors.New("gas limit is zero")
	case tx.To == nil && len(tx.Data) == 0:
		return errors.New("contract creation without init code")
	case tx.V != nil || tx.R != nil || tx.S != nil:
		return errors.New("transaction already carries a signature")
	}
	return nil
}

// SignedTx attaches a verified signature to tx, ready for broadcast.
func SignedTx(a Account, tx *types.DynamicFeeTx, sig []byte) (*types.Transaction, error) {
	if err := (TxAdapter{}).Verify(a, tx, sig); err != nil {
		return nil, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err)
	}
	sig, _ = normalize(sig)
	return types.NewTx(tx).WithSignature(types.LatestSignerForChainID(tx.ChainID), sig)
}

// TypedDataAdapter signs EIP-712 typed data (eth_signTypedData_v4). The
// domain must declare chainId and it must equal the account chain, so a
// signature cannot be replayed on another network.
type TypedDataAdapter struct{}

func (TypedDataAdapter) SigningBytes(a Account, data apitypes.TypedData) ([]byte, error) {
	chainID, err := accountChain(a)
	if err != nil {
		return nil, err
	}
	if _, ok := data.Types["EIP712Domain"]; !ok {
		return nil, errors.New("typed data lacks EIP712Domain type")
	}
	if data.Domain.ChainId == nil || (*big.Int)(data.Domain.ChainId).Cmp(chainID) != 0 {
		return nil, fmt.Errorf("typed data domain chainId %v does not match account chain %v", (*big.Int)(data.Domain.ChainId), chainID)
	}
	_, raw, err := apitypes.TypedDataAndHash(data)
	if err != nil {
		return nil, err
	}
	return []byte(raw), nil
}

func (t TypedDataAdapter) Verify(a Account, data apitypes.TypedData, sig []byte) error {
	b, err := t.SigningBytes(a, data)
	if err != nil {
		return err
	}
	return verify(a.Key, b, sig)
}

// PersonalAdapter signs personal_sign (EIP-191 version 0x45) messages. The
// format carries no chain ID: include the chain, a nonce and an expiry in the
// message text if the signature authorizes anything.
type PersonalAdapter struct{}

func (PersonalAdapter) SigningBytes(a Account, msg []byte) ([]byte, error) {
	if _, err := accountChain(a); err != nil {
		return nil, err
	}
	if len(msg) == 0 {
		return nil, errors.New("empty message")
	}
	_, text := accounts.TextAndHash(msg)
	return []byte(text), nil
}

func (p PersonalAdapter) Verify(a Account, msg []byte, sig []byte) error {
	b, err := p.SigningBytes(a, msg)
	if err != nil {
		return err
	}
	return verify(a.Key, b, sig)
}

// normalize copies sig and maps v from {27, 28} to {0, 1}.
func normalize(sig []byte) ([]byte, error) {
	if len(sig) != SignatureLength {
		return nil, fmt.Errorf("signature is %d bytes, want %d", len(sig), SignatureLength)
	}
	out := append([]byte(nil), sig...)
	if out[64] >= 27 {
		out[64] -= 27
	}
	r, s := new(big.Int).SetBytes(out[:32]), new(big.Int).SetBytes(out[32:64])
	if !crypto.ValidateSignatureValues(out[64], r, s, true) {
		return nil, errors.New("signature values out of range or high-s")
	}
	return out, nil
}

func verify(want common.Address, payload, sig []byte) error {
	norm, err := normalize(sig)
	if err != nil {
		return err
	}
	pub, err := crypto.SigToPub(crypto.Keccak256(payload), norm)
	if err != nil {
		return err
	}
	if got := crypto.PubkeyToAddress(*pub); got != want {
		return fmt.Errorf("signed by %s, want %s", got.Hex(), want.Hex())
	}
	return nil
}

// KeySigner signs with an in-memory secp256k1 key. Wrap it with
// passkey.Guard to require a user authorization per transaction.
type KeySigner struct{ key *ecdsa.PrivateKey }

// NewKeySigner wraps key. Use crypto.GenerateKey or crypto.HexToECDSA to obtain one.
func NewKeySigner(key *ecdsa.PrivateKey) (*KeySigner, error) {
	if key == nil || key.Curve != crypto.S256() {
		return nil, errors.New("invalid private key")
	}
	if _, err := crypto.ToECDSA(crypto.FromECDSA(key)); err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}
	return &KeySigner{key}, nil
}

// Address is the account controlled by the key.
func (s *KeySigner) Address() common.Address { return crypto.PubkeyToAddress(s.key.PublicKey) }

// Sign returns keccak256(payload) signed as r ‖ s ‖ v with v in {0, 1}.
func (s *KeySigner) Sign(ctx context.Context, payload []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || s.key == nil {
		return nil, errors.New("uninitialized signer")
	}
	return crypto.Sign(crypto.Keccak256(payload), s.key)
}

// TypedDataJSON encodes data as the eth_signTypedData_v4 parameter. Unlike
// json.Marshal of apitypes.TypedData it omits empty domain fields and writes
// chainId as a JSON number, as in the EIP-712 examples.
func TypedDataJSON(data apitypes.TypedData) ([]byte, error) {
	domain := data.Domain.Map()
	if id := data.Domain.ChainId; id != nil {
		domain["chainId"] = json.Number((*big.Int)(id).String())
	}
	return json.Marshal(map[string]any{
		"types": data.Types, "primaryType": data.PrimaryType, "domain": domain, "message": data.Message,
	})
}
