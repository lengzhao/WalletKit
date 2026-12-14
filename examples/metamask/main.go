// Command metamask is a browser demo of MetaMask on Sepolia: EIP-6963
// discovery, eth_requestAccounts, wallet_switchEthereumChain,
// eth_sendTransaction, personal_sign and eth_signTypedData_v4. The server
// prepares every request, then verifies the signature or checks the mined
// transaction with chains/evm. Wallet errors are classified, so a rejection
// in MetaMask (code 4001) is reported as walletkit.ErrRejected.
package main

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/evm"
)

//go:embed index.html
var files embed.FS

const requestTTL = 5 * time.Minute

type request struct {
	kind    string // "tx" | "personal" | "typed"
	account evm.Account
	tx      *types.DynamicFeeTx
	message []byte
	typed   apitypes.TypedData
	expires time.Time
}

type server struct {
	backend  evm.Backend
	chainID  uint64
	rpcURL   string
	explorer string
	poll     time.Duration
	wait     time.Duration

	mu      sync.Mutex
	pending map[string]*request
}

func main() {
	addr := flag.String("addr", "localhost:8081", "listen address")
	rpc := flag.String("rpc", "https://sepolia.drpc.org", "Sepolia JSON-RPC URL")
	explorer := flag.String("explorer", "https://sepolia.etherscan.io", "block explorer base URL")
	flag.Parse()

	client, err := ethclient.Dial(*rpc)
	if err != nil {
		log.Fatal(err)
	}
	s, err := newServer(context.Background(), client, *rpc, *explorer)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("WalletKit MetaMask demo on http://%s (chain %d via %s)", *addr, s.chainID, *rpc)
	srv := &http.Server{Addr: *addr, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func newServer(ctx context.Context, b evm.Backend, rpcURL, explorer string) (*server, error) {
	id, err := b.ChainID(ctx)
	if err != nil {
		return nil, fmt.Errorf("chain ID: %w", err)
	}
	return &server{
		backend: b, chainID: id.Uint64(), rpcURL: rpcURL, explorer: strings.TrimRight(explorer, "/"),
		poll: 3 * time.Second, wait: 3 * time.Minute, pending: map[string]*request{},
	}, nil
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		page, _ := files.ReadFile("index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	mux.HandleFunc("GET /api/config", s.config)
	mux.HandleFunc("POST /api/prepare", s.prepare)
	mux.HandleFunc("POST /api/finish", s.finish)
	return mux
}

func (s *server) config(w http.ResponseWriter, _ *http.Request) {
	reply(w, map[string]any{
		"chainId":   hexutil.EncodeUint64(s.chainID),
		"chainName": chainName(s.chainID),
		"rpcUrls":   []string{s.rpcURL},
		"explorer":  s.explorer,
	})
}

func chainName(id uint64) string {
	if id == evm.SepoliaChainID {
		return "Sepolia"
	}
	return fmt.Sprintf("Chain %d", id)
}

type prepareRequest struct {
	Kind  string `json:"kind"`
	From  string `json:"from"`
	To    string `json:"to"`
	Value string `json:"value"` // ETH, decimal
}

func (s *server) prepare(w http.ResponseWriter, r *http.Request) {
	var req prepareRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		fail(w, err)
		return
	}
	if !common.IsHexAddress(req.From) {
		fail(w, errors.New("invalid from address"))
		return
	}
	acct := evm.NewAccount(s.chainID, common.HexToAddress(req.From))
	p := &request{kind: req.Kind, account: acct, expires: time.Now().Add(requestTTL)}
	nonce := make([]byte, 16)
	rand.Read(nonce)

	var method string
	var params []any
	switch req.Kind {
	case "tx":
		to := acct.Key
		if req.To != "" {
			if !common.IsHexAddress(req.To) {
				fail(w, errors.New("invalid recipient"))
				return
			}
			to = common.HexToAddress(req.To)
		}
		value, err := parseEther(req.Value)
		if err != nil {
			fail(w, err)
			return
		}
		tx, err := evm.Prepare(r.Context(), s.backend, acct, &to, value, nil)
		if err != nil {
			fail(w, err)
			return
		}
		p.tx = tx
		method, params = "eth_sendTransaction", []any{evm.SendTransactionParams(acct, tx)}
	case "personal":
		p.message = fmt.Appendf(nil, "WalletKit demo sign-in\nChain: %s\nAccount: %s\nNonce: %x\nExpires: %s",
			acct.ChainID, acct.Address, nonce, p.expires.UTC().Format(time.RFC3339))
		method, params = "personal_sign", []any{hexutil.Encode(p.message), acct.Address}
	case "typed":
		p.typed = approval(s.chainID, acct.Key, new(big.Int).SetBytes(nonce), p.expires)
		data, err := evm.TypedDataJSON(p.typed)
		if err != nil {
			fail(w, err)
			return
		}
		method, params = "eth_signTypedData_v4", []any{acct.Address, string(data)}
	default:
		fail(w, fmt.Errorf("unknown kind %q", req.Kind))
		return
	}
	id := hex.EncodeToString(nonce)
	s.mu.Lock()
	s.pending[id] = p
	s.mu.Unlock()
	reply(w, map[string]any{"id": id, "method": method, "params": params})
}

// approval is the EIP-712 message the demo asks the user to sign.
func approval(chainID uint64, account common.Address, nonce *big.Int, expires time.Time) apitypes.TypedData {
	return apitypes.TypedData{
		Types: apitypes.Types{
			"EIP712Domain": {{Name: "name", Type: "string"}, {Name: "version", Type: "string"}, {Name: "chainId", Type: "uint256"}},
			"Approval": {
				{Name: "account", Type: "address"}, {Name: "action", Type: "string"},
				{Name: "nonce", Type: "uint256"}, {Name: "expires", Type: "uint256"},
			},
		},
		PrimaryType: "Approval",
		Domain:      apitypes.TypedDataDomain{Name: "WalletKit Demo", Version: "1", ChainId: math.NewHexOrDecimal256(int64(chainID))},
		Message: apitypes.TypedDataMessage{
			"account": account.Hex(), "action": "Approve demo session",
			"nonce": nonce.String(), "expires": fmt.Sprint(expires.Unix()),
		},
	}
}

type finishRequest struct {
	ID     string `json:"id"`
	Result string `json:"result"` // transaction hash or signature
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (s *server) finish(w http.ResponseWriter, r *http.Request) {
	var req finishRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		fail(w, err)
		return
	}
	s.mu.Lock()
	p := s.pending[req.ID]
	delete(s.pending, req.ID)
	s.mu.Unlock()
	if p == nil || time.Now().After(p.expires) {
		fail(w, fmt.Errorf("%w: unknown or expired request", walletkit.ErrUnauthorized))
		return
	}
	if req.Error != nil {
		fail(w, evm.WalletError(req.Error.Code, req.Error.Message))
		return
	}
	if p.kind == "tx" {
		s.finishTx(w, r.Context(), p, req.Result)
		return
	}
	sig, err := hexutil.Decode(req.Result)
	if err != nil {
		fail(w, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err))
		return
	}
	if p.kind == "personal" {
		err = evm.PersonalAdapter{}.Verify(p.account, p.message, sig)
	} else {
		err = evm.TypedDataAdapter{}.Verify(p.account, p.typed, sig)
	}
	if err != nil {
		fail(w, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err))
		return
	}
	reply(w, map[string]any{"verified": true, "kind": p.kind, "signer": p.account.Address})
}

func (s *server) finishTx(w http.ResponseWriter, ctx context.Context, p *request, result string) {
	b, err := hexutil.Decode(result)
	if err != nil || len(b) != common.HashLength {
		fail(w, fmt.Errorf("%w: invalid transaction hash", walletkit.ErrInvalidProof))
		return
	}
	hash := common.BytesToHash(b)
	ctx, cancel := context.WithTimeout(ctx, s.wait)
	defer cancel()
	receipt, err := evm.WaitReceipt(ctx, s.backend, hash, s.poll)
	if err != nil && !errors.Is(err, evm.ErrReverted) {
		fail(w, err)
		return
	}
	if _, verr := evm.VerifySent(ctx, s.backend, p.account, p.tx, hash); verr != nil {
		fail(w, verr)
		return
	}
	status := "success"
	if err != nil {
		status = "reverted"
	}
	reply(w, map[string]any{
		"hash": hash.Hex(), "status": status, "block": receipt.BlockNumber.String(),
		"gasUsed": receipt.GasUsed, "link": s.explorer + "/tx/" + hash.Hex(),
	})
}

// parseEther converts a decimal ETH amount ("0.001") to wei.
func parseEther(s string) (*big.Int, error) {
	if s == "" {
		return new(big.Int), nil
	}
	whole, frac, _ := strings.Cut(s, ".")
	if len(frac) > 18 || strings.ContainsAny(whole+frac, "+-") {
		return nil, fmt.Errorf("invalid ETH amount %q", s)
	}
	v, ok := new(big.Int).SetString(whole+frac+strings.Repeat("0", 18-len(frac)), 10)
	if !ok {
		return nil, fmt.Errorf("invalid ETH amount %q", s)
	}
	return v, nil
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	code, class := http.StatusBadRequest, "error"
	switch {
	case errors.Is(err, walletkit.ErrRejected):
		code, class = http.StatusConflict, "rejected"
	case errors.Is(err, walletkit.ErrUnauthorized):
		code, class = http.StatusForbidden, "unauthorized"
	case errors.Is(err, walletkit.ErrInvalidProof):
		code, class = http.StatusForbidden, "invalid_proof"
	}
	log.Printf("%s: %v", class, err)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error(), "class": class})
}
