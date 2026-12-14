package bitcoin

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
)

// SignetAPI is the public mempool.space signet REST endpoint.
const SignetAPI = "https://mempool.space/signet/api"

// ErrNotFound means the explorer does not know the transaction (yet).
var ErrNotFound = errors.New("bitcoin: not found")

// Client talks to an Esplora-compatible REST API such as mempool.space.
type Client struct {
	BaseURL string
	HTTP    *http.Client // nil uses a client with a 30s timeout
}

// Status is the confirmation state of a transaction.
type Status struct {
	Confirmed   bool   `json:"confirmed"`
	BlockHeight int64  `json:"block_height"`
	BlockHash   string `json:"block_hash"`
	BlockTime   int64  `json:"block_time"`
}

// Fees are recommended fee rates in sat/vB.
type Fees struct {
	Fastest  int64 `json:"fastestFee"`
	HalfHour int64 `json:"halfHourFee"`
	Hour     int64 `json:"hourFee"`
	Economy  int64 `json:"economyFee"`
	Minimum  int64 `json:"minimumFee"`
}

var defaultHTTP = &http.Client{Timeout: 30 * time.Second}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "text/plain")
	}
	h := c.HTTP
	if h == nil {
		h = defaultHTTP
	}
	resp, err := h.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %s %s", ErrNotFound, method, path)
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("bitcoin: %s %s: %s: %.300s", method, path, resp.Status, b)
	}
	if s, ok := out.(*string); ok {
		*s = strings.TrimSpace(string(b))
		return nil
	}
	return json.Unmarshal(b, out)
}

// UTXOs lists the unspent outputs of address.
func (c *Client) UTXOs(ctx context.Context, address string) ([]UTXO, error) {
	var raw []struct {
		TxID   string `json:"txid"`
		Vout   uint32 `json:"vout"`
		Value  int64  `json:"value"`
		Status Status `json:"status"`
	}
	if err := c.do(ctx, http.MethodGet, "/address/"+url.PathEscape(address)+"/utxo", nil, &raw); err != nil {
		return nil, err
	}
	utxos := make([]UTXO, len(raw))
	for i, r := range raw {
		utxos[i] = UTXO{TxID: r.TxID, Vout: r.Vout, Value: r.Value, Confirmed: r.Status.Confirmed}
	}
	return utxos, nil
}

// Transaction fetches a transaction by txid and checks that it hashes to
// txid, so a P2WPKH UTXO's amount is proven rather than taken on trust.
func (c *Client) Transaction(ctx context.Context, txid string) (*wire.MsgTx, error) {
	h, err := chainhash.NewHashFromStr(txid)
	if err != nil || len(txid) != 64 {
		return nil, fmt.Errorf("bitcoin: invalid txid %q", txid)
	}
	var raw string
	if err := c.do(ctx, http.MethodGet, "/tx/"+txid+"/hex", nil, &raw); err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("bitcoin: transaction %s: %w", txid, err)
	}
	tx := new(wire.MsgTx)
	if err := tx.Deserialize(bytes.NewReader(b)); err != nil {
		return nil, fmt.Errorf("bitcoin: transaction %s: %w", txid, err)
	}
	if tx.TxHash() != *h {
		return nil, fmt.Errorf("bitcoin: explorer returned a different transaction for %s", txid)
	}
	return tx, nil
}

// LoadPrevTxs sets PrevTx on every UTXO that lacks it, as BuildTransfer
// requires for P2WPKH accounts.
func (c *Client) LoadPrevTxs(ctx context.Context, utxos []UTXO) error {
	for i := range utxos {
		if utxos[i].PrevTx != nil {
			continue
		}
		tx, err := c.Transaction(ctx, utxos[i].TxID)
		if err != nil {
			return err
		}
		utxos[i].PrevTx = tx
	}
	return nil
}

// Fees returns the recommended fee rates.
func (c *Client) Fees(ctx context.Context) (Fees, error) {
	var f Fees
	err := c.do(ctx, http.MethodGet, "/v1/fees/recommended", nil, &f)
	return f, err
}

// Broadcast submits a signed transaction and returns its txid. It fails if the
// explorer reports a different txid.
func (c *Client) Broadcast(ctx context.Context, tx *wire.MsgTx) (string, error) {
	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		return "", err
	}
	var txid string
	if err := c.do(ctx, http.MethodPost, "/tx", []byte(hex.EncodeToString(buf.Bytes())), &txid); err != nil {
		return "", err
	}
	if want := tx.TxHash().String(); txid != want {
		return "", fmt.Errorf("bitcoin: explorer returned txid %q, expected %s", txid, want)
	}
	return txid, nil
}

// TxStatus returns the confirmation state; ErrNotFound if the tx is unknown.
func (c *Client) TxStatus(ctx context.Context, txid string) (Status, error) {
	var s Status
	if _, err := chainhash.NewHashFromStr(txid); err != nil || len(txid) != 64 {
		return s, fmt.Errorf("bitcoin: invalid txid %q", txid)
	}
	err := c.do(ctx, http.MethodGet, "/tx/"+txid+"/status", nil, &s)
	return s, err
}

// WaitConfirmed polls until txid is in a block or ctx ends. Transient errors
// (including ErrNotFound right after broadcast) are retried.
func (c *Client) WaitConfirmed(ctx context.Context, txid string, every time.Duration) (Status, error) {
	if every <= 0 {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	var last error
	for {
		s, err := c.TxStatus(ctx, txid)
		if err == nil && s.Confirmed {
			return s, nil
		}
		if ctx.Err() == nil {
			last = err
		}
		select {
		case <-ctx.Done():
			return s, errors.Join(ctx.Err(), last)
		case <-t.C:
		}
	}
}
