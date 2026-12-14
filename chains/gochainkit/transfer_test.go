package gochainkit_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lengzhao/WalletKit/chains/gochainkit"

	"github.com/lengzhao/GoChainKit/model/account"
)

const txA = "aa00000000000000000000000000000000000000000000000000000000000001"

// mockGateway serves GET /v1/transfers/{origin}/{tx} like GoChainKit S6
// (#59 ab135d7): it answers the view set for the path, records requests and
// answers anything else with the router's plain-text 404.
type mockGateway struct {
	mu    sync.Mutex
	views map[string]any // path -> JSON body
	calls []string
	delay time.Duration
	// status and body override the answer when status is non-zero.
	status int
	body   string
}

func newMock(t *testing.T) (*mockGateway, *gochainkit.Gateway) {
	m := &mockGateway{views: map[string]any{}}
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	return m, &gochainkit.Gateway{Base: srv.URL}
}

func (m *mockGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.calls = append(m.calls, r.URL.Path)
	v, ok := m.views[r.URL.Path]
	status, body, delay := m.status, m.body, m.delay
	m.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	switch {
	case status != 0:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	case !ok:
		http.NotFound(w, r) // net/http's plain "404 page not found"
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (m *mockGateway) set(origin uint32, tx string, v any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.views["/v1/transfers/"+itoa(origin)+"/"+tx] = v
}

func (m *mockGateway) requests() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.calls...)
}

func itoa(v uint32) string { b, _ := json.Marshal(v); return string(b) }

// hop builds one hop. block "" means no record; final marks the block final.
func hop(shard uint32, slot uint64, role, block string, final bool) gochainkit.TransferHop {
	h := gochainkit.TransferHop{Shard: shard, Slot: slot, At: "head-" + itoa(shard)}
	if block != "" {
		h.Found, h.Verified, h.Role, h.ActualSlot, h.Height, h.Block, h.Final = true, true, role, slot, slot, block, final
	}
	return h
}

// route is a transfer origin -> ... -> dst over shards, scheduled every 30
// slots from 100, with blocks[i] the processing block of hop i ("" none).
func route(tx string, amount uint64, shards []uint32, blocks []string, final []bool) gochainkit.TransferStatus {
	v := gochainkit.TransferStatus{Origin: shards[0], Tx: tx, Dst: shards[len(shards)-1], Amount: amount}
	verified, allFinal := 0, true
	for i, s := range shards {
		role := "forwarded"
		switch {
		case i == 0:
			role = "sent"
		case i == len(shards)-1:
			role = "credited"
		}
		h := hop(s, 100+uint64(i)*30, role, blocks[i], final[i])
		if h.Verified {
			verified++
			allFinal = allFinal && h.Final
		}
		v.Hops = append(v.Hops, h)
	}
	switch {
	case verified == len(shards):
		v.Status, v.Final = gochainkit.TransferCredited, allFinal
	default:
		v.Status = gochainkit.TransferInFlight
	}
	return v
}

func unknown(origin uint32, tx string) gochainkit.TransferStatus {
	return gochainkit.TransferStatus{Origin: origin, Tx: tx, Status: gochainkit.TransferUnknown,
		Hops: []gochainkit.TransferHop{{Shard: origin, At: "head"}}}
}

// TestTransferStatuses: each status the gateway reports is returned as is,
// with the hop evidence (processing block apart from the snapshot).
func TestTransferStatuses(t *testing.T) {
	m, gw := newMock(t)
	ctx := context.Background()
	shards := []uint32{3, 1, 0, 2}
	incomplete := route(txA, 50, shards, []string{"A", "B", "", ""}, []bool{true, true, false, false})
	incomplete.Status, incomplete.Hops[2].Error = gochainkit.TransferIncomplete, "shard 0 unreachable"
	conflict := route(txA, 50, shards, []string{"A", "", "", ""}, []bool{false, false, false, false})
	conflict.Status = gochainkit.TransferIncomplete
	conflict.Hops[1] = gochainkit.TransferHop{Shard: 1, Slot: 130, Found: true, Role: "forwarded", Block: "X", ActualSlot: 131, Conflict: "processed at slot 131, scheduled 130 (another branch)"}
	// A hop that cannot be read does not stop later hops from verifying.
	errThenVerified := route(txA, 50, shards, []string{"A", "B", "", "D"}, []bool{true, true, false, true})
	errThenVerified.Status, errThenVerified.Hops[2].Error = gochainkit.TransferIncomplete, "timeout"

	for name, c := range map[string]struct {
		view   gochainkit.TransferStatus
		status string
		final  bool
	}{
		"unknown":          {unknown(3, txA), gochainkit.TransferUnknown, false},
		"included":         {route(txA, 50, shards, []string{"A", "", "", ""}, []bool{true, false, false, false}), gochainkit.TransferInFlight, false},
		"forwarded":        {route(txA, 50, shards, []string{"A", "B", "", ""}, []bool{true, false, false, false}), gochainkit.TransferInFlight, false},
		"unreadable hop":   {incomplete, gochainkit.TransferIncomplete, false},
		"conflicting hop":  {conflict, gochainkit.TransferIncomplete, false},
		"error then later": {errThenVerified, gochainkit.TransferIncomplete, false},
		"credited":         {route(txA, 50, shards, []string{"A", "B", "C", "D"}, []bool{true, true, true, false}), gochainkit.TransferCredited, false},
		"final multi-hop":  {route(txA, 50, shards, []string{"A", "B", "C", "D"}, []bool{true, true, true, true}), gochainkit.TransferCredited, true},
		"final neighbor":   {route(txA, 50, []uint32{3, 1}, []string{"A", "B"}, []bool{true, true}), gochainkit.TransferCredited, true},
	} {
		m.set(3, txA, c.view)
		got, err := gw.Transfer(ctx, 3, txA)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Status != c.status || got.Final != c.final || len(got.Hops) != len(c.view.Hops) {
			t.Fatalf("%s: got %s final=%v, want %s final=%v", name, got.Status, got.Final, c.status, c.final)
		}
		for i, h := range got.Hops {
			if h != c.view.Hops[i] {
				t.Fatalf("%s: hop %d = %+v, want %+v", name, i, h, c.view.Hops[i])
			}
		}
	}
}

// TestTransferRejectsMismatch: an answer about another message, or whose
// summary claims more than its hops show, is an error, never a status. Each
// case must fail for its own reason (want), so a check cannot hide behind
// another one.
func TestTransferRejectsMismatch(t *testing.T) {
	m, gw := newMock(t)
	ctx := context.Background()
	shards := []uint32{0, 1, 3} // shardcap.Path(0, 3)
	good := func() gochainkit.TransferStatus {
		return route(txA, 50, shards, []string{"A", "B", "C"}, []bool{true, true, true})
	}
	type change = func(*gochainkit.TransferStatus)
	cases := map[string]struct {
		mod  change
		want string
	}{
		"other origin":          {func(v *gochainkit.TransferStatus) { v.Origin = 1 }, "gateway answered for 1/"},
		"other tx":              {func(v *gochainkit.TransferStatus) { v.Tx = strings.Repeat("bb", 32) }, "gateway answered for 0/bb"},
		"route not from origin": {func(v *gochainkit.TransferStatus) { v.Hops[0].Shard = 1 }, "route does not start at the origin"},
		"no hops":               {func(v *gochainkit.TransferStatus) { v.Hops = nil }, "route does not start at the origin"},

		// Roles: a credit needs the destination's own credit record.
		"destination only forwarded": {func(v *gochainkit.TransferStatus) { v.Hops[2].Role = "forwarded" }, `hop 2 (shard 3) verified as "forwarded", the protocol requires "credited"`},
		"destination role missing":   {func(v *gochainkit.TransferStatus) { v.Hops[2].Role = "" }, `hop 2 (shard 3) verified as "", the protocol requires "credited"`},
		"destination recorded sent":  {func(v *gochainkit.TransferStatus) { v.Hops[2].Role = "sent" }, `requires "credited"`},
		"relay recorded credited":    {func(v *gochainkit.TransferStatus) { v.Hops[1].Role = "credited" }, `hop 1 (shard 1) verified as "credited", the protocol requires "forwarded"`},
		"relay role missing":         {func(v *gochainkit.TransferStatus) { v.Hops[1].Role = "" }, `requires "forwarded"`},
		"origin recorded forwarded":  {func(v *gochainkit.TransferStatus) { v.Hops[0].Role = "forwarded" }, `hop 0 (shard 0) verified as "forwarded", the protocol requires "sent"`},
		"origin role missing":        {func(v *gochainkit.TransferStatus) { v.Hops[0].Role = "" }, `requires "sent"`},
		"in flight, relay as credit": {func(v *gochainkit.TransferStatus) {
			v.Status, v.Final, v.Hops[2] = gochainkit.TransferInFlight, false, hop(3, 160, "", "", false)
			v.Hops[1].Role = "credited"
		}, `requires "forwarded"`},

		// Slots: processed at the scheduled slot, on one schedule.
		"destination off schedule": {func(v *gochainkit.TransferStatus) { v.Hops[2].ActualSlot = 161 }, "hop 2 (shard 3) processed at slot 161, scheduled 160"},
		"origin off schedule":      {func(v *gochainkit.TransferStatus) { v.Hops[0].ActualSlot = 99 }, "hop 0 (shard 0) processed at slot 99, scheduled 100"},
		"schedule not uniform": {func(v *gochainkit.TransferStatus) {
			v.Hops[2].Slot, v.Hops[2].ActualSlot = 170, 170
		}, "hop 2 scheduled at slot 170, the route schedule gives 100 + 2×30"},
		"schedule not after send": {func(v *gochainkit.TransferStatus) {
			v.Hops[1].Slot, v.Hops[1].ActualSlot = 100, 100
		}, "hop 1 scheduled at slot 100, not after the send at 100"},

		// Route: exactly the tree path to the destination.
		"hop skipped": {func(v *gochainkit.TransferStatus) {
			v.Hops = []gochainkit.TransferHop{v.Hops[0], v.Hops[2]}
		}, "2 hops, the route 0→3 has 3"},
		"other relay":                  {func(v *gochainkit.TransferStatus) { v.Hops[1].Shard = 2 }, "hop 1 is shard 2, the route 0→3 passes 1"},
		"credited, not at destination": {func(v *gochainkit.TransferStatus) { v.Dst = 4 }, "hop 2 is shard 3, the route 0→4 passes 4"},
		"destination is origin":        {func(v *gochainkit.TransferStatus) { v.Dst = 0 }, "destination is the origin shard 0"},
		"route without verified send": {func(v *gochainkit.TransferStatus) {
			v.Status, v.Final, v.Hops = gochainkit.TransferUnknown, false, []gochainkit.TransferHop{hop(0, 100, "", "", false), hop(1, 130, "", "", false)}
		}, "2 hops while the origin's send is not verified"},

		// Evidence behind the summary.
		"credited, hop unverified": {func(v *gochainkit.TransferStatus) { v.Hops[1].Verified, v.Hops[1].Found = false, false }, "has no record but reports a role, block or finality"},
		"final, hop not final":     {func(v *gochainkit.TransferStatus) { v.Hops[2].Final = false }, "final while a hop's block is not final"},
		"final while in flight": {func(v *gochainkit.TransferStatus) {
			v.Status, v.Hops[2] = gochainkit.TransferInFlight, hop(3, 160, "", "", false)
		}, "final while in_flight"},
		"verified without block": {func(v *gochainkit.TransferStatus) { v.Hops[1].Block = "" }, "verified without a recorded block"},
		"verified with conflict": {func(v *gochainkit.TransferStatus) { v.Hops[1].Conflict = "other branch" }, "verified with a conflict or error"},
		"verified after missing hop": {func(v *gochainkit.TransferStatus) {
			v.Final, v.Status, v.Hops[1] = false, gochainkit.TransferInFlight, hop(1, 130, "", "", false)
		}, "verified after a hop without a record"},
		"missing hop with block": {func(v *gochainkit.TransferStatus) {
			v.Final, v.Status, v.Hops[2] = false, gochainkit.TransferInFlight, hop(3, 160, "", "", false)
			v.Hops[2].Block = "C"
		}, "hop 2 (shard 3) has no record but reports a role, block or finality"},
		"unexplained record":         {func(v *gochainkit.TransferStatus) { v.Hops[1].Verified = false }, "unverified record without a conflict"},
		"in_flight, all verified":    {func(v *gochainkit.TransferStatus) { v.Status, v.Final = gochainkit.TransferInFlight, false }, "in_flight does not match its hops"},
		"incomplete, nothing broken": {func(v *gochainkit.TransferStatus) { v.Status, v.Final = gochainkit.TransferIncomplete, false }, "incomplete without a conflicting or unreadable hop"},
		"unknown, origin has record": {func(v *gochainkit.TransferStatus) { v.Status, v.Final = gochainkit.TransferUnknown, false }, "unknown while the origin answered"},
		"unrecognized status":        {func(v *gochainkit.TransferStatus) { v.Status, v.Final = "confirmed", false }, `unrecognized status "confirmed"`},
	}
	for name, c := range cases {
		v := good()
		c.mod(&v)
		m.set(0, txA, v)
		got, err := gw.Transfer(ctx, 0, txA)
		if err == nil {
			t.Fatalf("%s: accepted %+v", name, got)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v, want %q", name, err, c.want)
		}
	}
	// A neighbor credit whose destination only forwarded is not a credit.
	n := route(txA, 50, []uint32{0, 1}, []string{"A", "B"}, []bool{true, true})
	n.Hops[1].Role = "forwarded"
	m.set(0, txA, n)
	if _, err := gw.Transfer(ctx, 0, txA); err == nil || !strings.Contains(err.Error(), `requires "credited"`) {
		t.Fatalf("neighbor destination forwarded: %v", err)
	}
	// A node's own record (not the gateway's view) has no status.
	m.set(0, txA, map[string]any{"origin": 0, "tx": txA, "found": true, "role": "sent", "block": "A"})
	if _, err := gw.Transfer(ctx, 0, txA); err == nil {
		t.Fatal("node record accepted as a gateway view")
	}
	m.set(0, txA, good())
	if _, err := gw.Transfer(ctx, 0, txA); err != nil {
		t.Fatal(err)
	}
	// The ID is case-insensitive on the wire and normalized on the way out.
	if _, err := gw.Transfer(ctx, 0, strings.ToUpper(txA)); err != nil {
		t.Fatal(err)
	}
}

// TestTransferEndpointErrors: unsupported endpoint, gateway errors, invalid
// IDs and the caller's deadline.
func TestTransferEndpointErrors(t *testing.T) {
	m, gw := newMock(t)
	ctx := context.Background()

	if _, err := gw.Transfer(ctx, 0, txA); !errors.Is(err, gochainkit.ErrNoTransferQuery) {
		t.Fatalf("pre-S6 gateway: %v", err)
	}
	for _, c := range []struct {
		status int
		body   string
	}{
		{http.StatusNotFound, `{"error":{"code":"not_found","message":"no such shard"}}`},
		{http.StatusBadGateway, `{"error":{"code":"shard_unavailable","message":"shard 0 down"}}`},
		{http.StatusBadRequest, `{"error":{"code":"invalid_input","message":"bad"}}`},
	} {
		m.mu.Lock()
		m.status, m.body = c.status, c.body
		m.mu.Unlock()
		_, err := gw.Transfer(ctx, 0, txA)
		var api *gochainkit.APIError
		if !errors.As(err, &api) || api.Status != c.status || errors.Is(err, gochainkit.ErrNoTransferQuery) {
			t.Fatalf("HTTP %d: %v", c.status, err)
		}
	}
	m.mu.Lock()
	m.status = 0
	m.mu.Unlock()

	before := len(m.requests())
	for _, id := range []string{"", "zz", txA[:62], txA + "00"} {
		if _, err := gw.Transfer(ctx, 0, id); err == nil {
			t.Fatalf("ID %q accepted", id)
		}
	}
	if n := len(m.requests()) - before; n != 0 {
		t.Fatalf("invalid IDs sent %d requests", n)
	}

	m.set(0, txA, unknown(0, txA))
	m.mu.Lock()
	m.delay = 5 * time.Second
	m.mu.Unlock()
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := gw.Transfer(short, 0, txA); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline: %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("query outlived the caller's deadline")
	}
}

// TestTransferFollowsReorg: successive queries report each shard's current
// canonical state. After the origin block is replaced the earlier credit is
// gone (unknown), the replay on the new branch is reported with its new
// blocks, and finality is reported only once every new block is final.
// Interpreting the sequence (revocation, re-credit) is the upstream
// tracker's job; this checks the single query never carries an old credit.
func TestTransferFollowsReorg(t *testing.T) {
	m, gw := newMock(t)
	ctx := context.Background()
	shards := []uint32{1, 0, 2}
	steps := []struct {
		view   gochainkit.TransferStatus
		status string
		final  bool
		blocks []string
	}{
		{route(txA, 50, shards, []string{"A1", "", ""}, []bool{false, false, false}), gochainkit.TransferInFlight, false, []string{"A1"}},
		{route(txA, 50, shards, []string{"A1", "B1", "C1"}, []bool{false, false, false}), gochainkit.TransferCredited, false, []string{"A1", "B1", "C1"}},
		// Origin block A1 replaced: the send is gone on the canonical chain.
		{unknown(1, txA), gochainkit.TransferUnknown, false, nil},
		// Only the destination rolled back: hop 2 has no record again.
		{route(txA, 50, shards, []string{"A2", "B2", ""}, []bool{false, false, false}), gochainkit.TransferInFlight, false, []string{"A2", "B2"}},
		{route(txA, 50, shards, []string{"A2", "B2", "C2"}, []bool{true, true, false}), gochainkit.TransferCredited, false, []string{"A2", "B2", "C2"}},
		{route(txA, 50, shards, []string{"A2", "B2", "C2"}, []bool{true, true, true}), gochainkit.TransferCredited, true, []string{"A2", "B2", "C2"}},
	}
	for i, s := range steps {
		m.set(1, txA, s.view)
		got, err := gw.Transfer(ctx, 1, txA)
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		var blocks []string
		for _, h := range got.Hops {
			if h.Verified {
				blocks = append(blocks, h.Block)
			}
		}
		if got.Status != s.status || got.Final != s.final || strings.Join(blocks, ",") != strings.Join(s.blocks, ",") {
			t.Fatalf("step %d: %s final=%v blocks %v, want %s final=%v blocks %v", i, got.Status, got.Final, blocks, s.status, s.final, s.blocks)
		}
	}
	// A stale gateway that still claims the old credit while a hop now
	// conflicts (another branch) is rejected rather than reported.
	stale := route(txA, 50, shards, []string{"A1", "B1", "C1"}, []bool{true, true, true})
	stale.Hops[2].Conflict = "processed at slot 161, scheduled 160 (another branch)"
	m.set(1, txA, stale)
	if _, err := gw.Transfer(ctx, 1, txA); err == nil {
		t.Fatal("credit with a conflicting hop accepted")
	}
}

// TestTransferOf binds the query to a signed cross-shard transfer: origin
// and ID come from the signed bytes, the view must carry its destination
// and amount.
func TestTransferOf(t *testing.T) {
	n, a, signer := setup(t)
	ctx := context.Background()
	m, gw := newMock(t)
	signed, err := gochainkit.Sign(ctx, n.p, a, gochainkit.Tx{Kind: account.KindXTransfer, Shard: account.ShardID(1), DstShard: account.ShardID(0), Nonce: 1, To: bob(), Amount: 50, Fee: 5}, signer)
	if err != nil {
		t.Fatal(err)
	}
	m.set(1, signed.ID, route(signed.ID, 50, []uint32{1, 0}, []string{"A", "B"}, []bool{true, true}))
	got, err := gw.TransferOf(ctx, n.p, signed)
	if err != nil || got.Status != gochainkit.TransferCredited || !got.Final {
		t.Fatalf("bound query: %+v %v", got, err)
	}
	if r := m.requests(); r[len(r)-1] != "/v1/transfers/1/"+signed.ID {
		t.Fatalf("queried %s", r[len(r)-1])
	}
	// Not yet sent: unknown carries no destination or amount to compare.
	m.set(1, signed.ID, unknown(1, signed.ID))
	if got, err := gw.TransferOf(ctx, n.p, signed); err != nil || got.Status != gochainkit.TransferUnknown {
		t.Fatalf("unknown: %+v %v", got, err)
	}
	for name, v := range map[string]gochainkit.TransferStatus{
		"other amount": route(signed.ID, 49, []uint32{1, 0}, []string{"A", "B"}, []bool{true, true}),
		"other dst":    route(signed.ID, 50, []uint32{1, 0, 2}, []string{"A", "B", "C"}, []bool{true, true, true}),
	} {
		m.set(1, signed.ID, v)
		if _, err := gw.TransferOf(ctx, n.p, signed); err == nil || !strings.Contains(err.Error(), "signed 50 to shard 0") {
			t.Fatalf("%s: %v", name, err)
		}
	}

	before := len(m.requests())
	otherID := signed
	otherID.ID = strings.Repeat("ab", 32)
	relabelled := signed
	relabelled.Shard = 0
	intra, err := gochainkit.Sign(ctx, n.p, a, transfer(1, 2, 2), signer)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		p *gochainkit.Platform
		s gochainkit.Signed
	}{
		"ID not of the signed bytes": {n.p, otherID},
		"relabelled shard":           {n.p, relabelled},
		"intra-shard transfer":       {n.p, intra},
		"garbage data":               {n.p, gochainkit.Signed{ID: signed.ID, Shard: 1, Data: "!"}},
		"other platform":             {differentPlatform(n.p), signed},
	} {
		if _, err := gw.TransferOf(ctx, c.p, c.s); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if n := len(m.requests()) - before; n != 0 {
		t.Fatalf("rejected bindings sent %d requests", n)
	}
}

// differentPlatform returns p with other chain IDs, as another platform.
func differentPlatform(p *gochainkit.Platform) *gochainkit.Platform {
	q := *p
	q.Shards = append([]gochainkit.Shard(nil), p.Shards...)
	for i := range q.Shards {
		q.Shards[i].Chain = strings.Repeat("cd", 32)
	}
	return &q
}
