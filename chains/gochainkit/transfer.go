package gochainkit

// Cross-shard transfer query (GoChainKit S6, cross-shard.md D12).
//
// The gateway's GET /v1/transfers/{origin}/{tx} follows message (origin, tx)
// along its route and answers with every hop's own record, read from that
// shard's canonical state. This file is a single-shot client of that view:
// it binds the answer to the requested origin and transaction, rejects an
// answer whose summary (status, final) is not backed by its per-hop
// evidence, and returns the raw view. Following a transfer over time (stages,
// revocation and re-credit after a reorg, waiting) is the tracker of
// GoChainKit's wallet (shard 07) and is not re-implemented here.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"net/http"
	"strconv"
	"strings"

	shardcap "github.com/lengzhao/GoChainKit/cap/shard"
	"github.com/lengzhao/GoChainKit/model/account"
)

// Gateway statuses of a cross-shard transfer (GoChainKit S6).
const (
	// TransferUnknown: the origin's canonical chain has no send record
	// (not included yet, rolled back, or not a cross-shard transfer).
	TransferUnknown = "unknown"
	// TransferInFlight: a verified prefix of hops, the rest not processed.
	TransferInFlight = "in_flight"
	// TransferIncomplete: a hop could not be read or its record conflicts
	// with the message or the schedule (for instance another branch).
	TransferIncomplete = "incomplete"
	// TransferCredited: every hop verified, the destination credited.
	TransferCredited = "credited"
)

// TransferHop is one shard's answer for a message. Slot is the scheduled
// slot (origin slot + i×K); ActualSlot, Height and Block are the block that
// processed the message on that shard; At is the snapshot (head) the shard
// answered from. Block and At differ: a hop processed in block B is read at
// a later head, and a reorg can replace B while the head moves on.
type TransferHop struct {
	Shard      uint32 `json:"shard"`
	Slot       uint64 `json:"slot,string"`
	Verified   bool   `json:"verified"`
	Found      bool   `json:"found"`
	Role       string `json:"role,omitempty"` // sent, forwarded or credited
	ActualSlot uint64 `json:"actualSlot,string,omitempty"`
	Height     uint64 `json:"height,string,omitempty"`
	Block      string `json:"block,omitempty"`
	Final      bool   `json:"final"`
	At         string `json:"at,omitempty"`
	Conflict   string `json:"conflict,omitempty"`
	Error      string `json:"error,omitempty"`
}

// TransferStatus is the gateway's per-hop view of a cross-shard transfer,
// as returned. Hops[0] is the origin (the send), the last hop the
// destination (the credit). Final is only ever true for a credited transfer
// whose every hop's processing block is final; Gateway.Transfer rejects an
// answer claiming more than its hops show.
type TransferStatus struct {
	Origin uint32        `json:"origin"`
	Tx     string        `json:"tx"`
	Dst    uint32        `json:"dst"`
	Amount uint64        `json:"amount,string"`
	Status string        `json:"status"`
	Final  bool          `json:"final"`
	Hops   []TransferHop `json:"hops"`
}

// ErrNoTransferQuery reports a gateway without the S6 transfer endpoint.
var ErrNoTransferQuery = errors.New("gochainkit: gateway has no /v1/transfers endpoint (needs GoChainKit S6)")

// Transfer reads the view of message (origin, tx) once. tx is the hex
// transaction ID on the origin shard. The answer must be about this message
// and consistent with its own hops; otherwise an error is returned and no
// status, so another transfer's credit or finality is never reported as
// this one's.
func (g *Gateway) Transfer(ctx context.Context, origin uint32, tx string) (TransferStatus, error) {
	if raw, err := hex.DecodeString(tx); err != nil || len(raw) != 32 {
		return TransferStatus{}, errors.New("gochainkit: transaction ID must be 64 hex digits")
	}
	tx = strings.ToLower(tx)
	var out TransferStatus
	err := g.do(ctx, http.MethodGet, "/v1/transfers/"+strconv.FormatUint(uint64(origin), 10)+"/"+tx, nil, &out)
	var api *APIError
	if errors.As(err, &api) && api.Status == http.StatusNotFound && api.Code == "" {
		// The router's plain-text 404: the route does not exist. An S6
		// gateway answers its own errors as JSON with a code.
		return TransferStatus{}, ErrNoTransferQuery
	}
	if err != nil {
		return TransferStatus{}, err
	}
	if err := CheckTransfer(origin, tx, out); err != nil {
		return TransferStatus{}, err
	}
	return out, nil
}

// CheckTransfer verifies that v answers for message (origin, tx) and that
// its summary is backed by its hops:
//
//   - unknown: the origin hop has no record;
//   - in_flight: a verified prefix of hops, then hops without a record, no
//     conflict and no read error;
//   - incomplete: some hop has a conflict or a read error;
//   - credited: every hop verified, from the origin to the destination;
//   - final: credited and every hop's block final.
//
// The route and every verified hop are checked against the protocol of
// GoChainKit S6 (#59), so a credit or finality is never reported without
// the destination's own credit record:
//
//   - while the origin's send is not verified, the view has the origin hop
//     only (the route is not known);
//   - once it is, the hops are exactly the tree path shardcap.Path(origin,
//     dst) to a destination other than the origin, scheduled at
//     slot_0 + i×K for one K > 0;
//   - a verified hop has a record (Found), the block that processed it, the
//     role of its position (sent at the origin, forwarded in between,
//     credited at the destination) and was processed at its scheduled slot;
//     it follows no hop without a record;
//   - a hop without a record carries no role, block or finality.
func CheckTransfer(origin uint32, tx string, v TransferStatus) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("gochainkit: transfer %d/%s: "+format, append([]any{origin, tx}, a...)...)
	}
	if v.Origin != origin || !strings.EqualFold(v.Tx, tx) {
		return bad("gateway answered for %d/%s", v.Origin, v.Tx)
	}
	if len(v.Hops) == 0 || v.Hops[0].Shard != origin {
		return bad("route does not start at the origin")
	}
	if err := checkRoute(v); err != nil {
		return bad("%v", err)
	}
	broken, missing, verified, final := false, false, 0, true
	for i, h := range v.Hops {
		if !h.Found && (h.Role != "" || h.Block != "" || h.Final || h.Verified) {
			return bad("hop %d (shard %d) has no record but reports a role, block or finality", i, h.Shard)
		}
		if h.Verified {
			if want := hopRole(i, len(v.Hops)); h.Role != want {
				return bad("hop %d (shard %d) verified as %q, the protocol requires %q", i, h.Shard, h.Role, want)
			}
			if h.ActualSlot != h.Slot {
				return bad("hop %d (shard %d) processed at slot %d, scheduled %d", i, h.Shard, h.ActualSlot, h.Slot)
			}
		}
		switch {
		case h.Conflict != "" || h.Error != "":
			broken = true
			if h.Verified {
				return bad("hop %d (shard %d) verified with a conflict or error", i, h.Shard)
			}
		case h.Verified:
			if !h.Found || h.Block == "" {
				return bad("hop %d (shard %d) verified without a recorded block", i, h.Shard)
			}
			if missing {
				return bad("hop %d (shard %d) verified after a hop without a record", i, h.Shard)
			}
			verified++
			final = final && h.Final
		case h.Found:
			// A record that is neither verified nor conflicting is
			// unexplained.
			return bad("hop %d (shard %d) has an unverified record without a conflict", i, h.Shard)
		default:
			missing = true
		}
	}
	if v.Final && v.Status != TransferCredited {
		return bad("final while %s", v.Status)
	}
	switch v.Status {
	case TransferUnknown:
		if v.Hops[0].Found || v.Hops[0].Error != "" || len(v.Hops) != 1 {
			return bad("unknown while the origin answered a record or an error")
		}
	case TransferInFlight:
		if broken || verified == len(v.Hops) || verified == 0 {
			return bad("in_flight does not match its hops")
		}
	case TransferIncomplete:
		if !broken {
			return bad("incomplete without a conflicting or unreadable hop")
		}
	case TransferCredited:
		if broken || verified != len(v.Hops) || len(v.Hops) < 2 {
			return bad("credited without every hop verified up to the destination")
		}
		if v.Final && !final {
			return bad("final while a hop's block is not final")
		}
	default:
		return bad("unrecognized status %q", v.Status)
	}
	return nil
}

// hopRole is the role hop i of an n-hop route records (GoChainKit S6).
func hopRole(i, n int) string {
	switch {
	case i == 0:
		return "sent"
	case i == n-1:
		return "credited"
	}
	return "forwarded"
}

// checkRoute checks the hops against the route of the message: the origin
// hop alone until the send is verified, then the tree path to v.Dst on the
// schedule slot_0 + i×K.
func checkRoute(v TransferStatus) error {
	if !v.Hops[0].Verified {
		if len(v.Hops) != 1 {
			return fmt.Errorf("%d hops while the origin's send is not verified", len(v.Hops))
		}
		return nil
	}
	if v.Dst == v.Origin {
		return fmt.Errorf("destination is the origin shard %d", v.Dst)
	}
	path := shardcap.Path(v.Origin, v.Dst)
	if len(path) != len(v.Hops) {
		return fmt.Errorf("%d hops, the route %d→%d has %d", len(v.Hops), v.Origin, v.Dst, len(path))
	}
	start := v.Hops[0].Slot
	var k uint64
	for i, h := range v.Hops {
		if h.Shard != path[i] {
			return fmt.Errorf("hop %d is shard %d, the route %d→%d passes %d", i, h.Shard, v.Origin, v.Dst, path[i])
		}
		if i == 0 {
			continue
		}
		if i == 1 {
			if h.Slot <= start {
				return fmt.Errorf("hop 1 scheduled at slot %d, not after the send at %d", h.Slot, start)
			}
			k = h.Slot - start
		}
		hi, d := bits.Mul64(uint64(i), k)
		at, carry := bits.Add64(start, d, 0)
		if hi != 0 || carry != 0 || h.Slot != at {
			return fmt.Errorf("hop %d scheduled at slot %d, the route schedule gives %d + %d×%d", i, h.Slot, start, i, k)
		}
	}
	return nil
}

// TransferOf reads the view of a signed cross-shard transfer. The origin and
// ID come from the signed bytes, not the summary fields: the transaction ID
// is recomputed on the executing chain of p and must equal s.ID. A known
// view must carry the signed destination and amount.
func (g *Gateway) TransferOf(ctx context.Context, p *Platform, s Signed) (TransferStatus, error) {
	t, err := s.Decode()
	if err != nil {
		return TransferStatus{}, fmt.Errorf("gochainkit: signed transaction: %w", err)
	}
	if t.Kind != account.KindXTransfer || t.Shard == nil || t.DstShard == nil {
		return TransferStatus{}, errors.New("gochainkit: not a cross-shard transfer")
	}
	if *t.Shard != s.Shard {
		return TransferStatus{}, fmt.Errorf("gochainkit: signed for shard %d, labelled %d", *t.Shard, s.Shard)
	}
	chain, err := p.Chain(*t.Shard)
	if err != nil {
		return TransferStatus{}, err
	}
	w, err := account.Wrap(t, chain)
	if err != nil {
		return TransferStatus{}, err
	}
	id := hex.EncodeToString([]byte(w.ID()))
	if !strings.EqualFold(id, s.ID) {
		return TransferStatus{}, fmt.Errorf("gochainkit: signed transaction ID is %s, not %s", id, s.ID)
	}
	v, err := g.Transfer(ctx, *t.Shard, id)
	if err != nil {
		return v, err
	}
	if v.Status != TransferUnknown && (v.Dst != *t.DstShard || v.Amount != t.Amount) {
		return TransferStatus{}, fmt.Errorf("gochainkit: transfer %d/%s: gateway reports %d to shard %d, signed %d to shard %d",
			*t.Shard, id, v.Amount, v.Dst, t.Amount, *t.DstShard)
	}
	return v, nil
}
