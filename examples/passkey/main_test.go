package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"github.com/lengzhao/WalletKit/passkey"
)

// TestDrillOverHTTP replays the real-device drill with a software
// authenticator against the same HTTP API the browser page uses.
func TestDrillOverHTTP(t *testing.T) {
	const origin = "http://localhost:8080"
	h, err := newServer("localhost", origin)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	call := func(path string, body []byte, want int, out any) {
		t.Helper()
		res, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		t.Logf("POST %s -> %d %s", path, res.StatusCode, bytes.TrimSpace(b))
		if res.StatusCode != want {
			t.Fatalf("POST %s: status %d, want %d", path, res.StatusCode, want)
		}
		if out != nil {
			if err := json.Unmarshal(b, out); err != nil {
				t.Fatal(err)
			}
		}
	}
	register := func(dev *virtualauthn.Authenticator, want int) {
		t.Helper()
		var b struct {
			Ceremony string
			Options  protocol.CredentialCreation
		}
		call("/api/register/begin", []byte("{}"), 200, &b)
		call("/api/register/finish?ceremony="+url.QueryEscape(b.Ceremony), dev.Create(&b.Options), want, nil)
	}
	authorize := func(dev *virtualauthn.Authenticator, req string, tamper string, want int) (string, []byte) {
		t.Helper()
		var b struct {
			Ceremony string
			Options  protocol.CredentialAssertion
		}
		call("/api/authorize/begin", []byte(req), 200, &b)
		resp := dev.Get(&b.Options, []byte("demo-user"))
		path := "/api/authorize/finish?ceremony=" + url.QueryEscape(b.Ceremony) + "&tamper=" + tamper
		call(path, resp, want, nil)
		return path, resp
	}
	tx := `{"purpose":"tx","to":"` + bob + `","amount":10,"shard":0,"dst":1}`

	phone := virtualauthn.New("localhost", origin)
	register(phone, 200)
	path, resp := authorize(phone, tx, "0", 200)
	call(path, resp, 403, nil)     // replay
	authorize(phone, tx, "1", 403) // tamper

	evil := virtualauthn.New("localhost", "https://evil.test")
	evil.ID, evil.Key = phone.ID, phone.Key
	evil.Count = phone.Count
	authorize(evil, tx, "0", 403) // wrong origin

	backup := virtualauthn.New("localhost", origin)
	var b struct{ Ceremony string }
	call("/api/register/begin", []byte("{}"), 403, &b) // backup without approval
	authorize(phone, `{"purpose":"add-passkey"}`, "0", 200)
	register(backup, 200)

	// Revoking needs a passkey approval for that credential.
	authorize(backup, `{"purpose":"revoke","credential":"`+b64(phone.ID)+`"}`, "0", 200)
	authorize(phone, tx, "0", 403)  // revoked
	authorize(backup, tx, "0", 200) // recovery path
}

// Cross-site and rebinding requests are refused before reaching the handlers.
func TestSameOrigin(t *testing.T) {
	const origin = "http://localhost:8080"
	h, err := newServer("localhost", origin)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		host, origin, ctype string
		want                int
	}{
		"text/plain CSRF":  {"localhost:8080", "", "text/plain", http.StatusUnsupportedMediaType},
		"foreign origin":   {"localhost:8080", "https://evil.test", "application/json", http.StatusForbidden},
		"rebinding host":   {"evil.test", origin, "application/json", http.StatusMisdirectedRequest},
		"same origin json": {"localhost:8080", origin, "application/json", http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/register/begin", strings.NewReader("{}"))
		req.Host = tc.host
		req.Header.Set("Content-Type", tc.ctype)
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d", name, rec.Code, tc.want)
		}
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

var bob = strings.Repeat("b0", 32)

// TestSPCDrillOverHTTP replays the SPC part of the drill: the browser shows
// the payment request natively and returns a "payment.get" assertion.
func TestSPCDrillOverHTTP(t *testing.T) {
	const origin = "http://localhost:8080"
	h, err := newServer("localhost", origin)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	call := func(path string, body []byte, want int, out any) {
		t.Helper()
		res, err := http.Post(srv.URL+path, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		t.Logf("POST %s -> %d %s", path, res.StatusCode, bytes.TrimSpace(b))
		if res.StatusCode != want {
			t.Fatalf("POST %s: status %d, want %d", path, res.StatusCode, want)
		}
		if out != nil {
			if err := json.Unmarshal(b, out); err != nil {
				t.Fatal(err)
			}
		}
	}
	phone := virtualauthn.New("localhost", origin)
	var reg struct {
		Ceremony string
		Options  protocol.CredentialCreation
	}
	call("/api/register/begin", []byte(`{"spc":true}`), 200, &reg)
	if reg.Options.Response.Extensions.Extra["payment"] == nil {
		t.Fatal("SPC registration without payment extension")
	}
	call("/api/register/finish?spc=1&ceremony="+url.QueryEscape(reg.Ceremony), phone.Create(&reg.Options), 200, nil)

	type begin struct {
		Ceremony string
		SPC      passkey.PaymentRequest
		Options  protocol.CredentialAssertion
		TX       struct {
			To     string
			Amount uint64
			Fee    uint64
			Native map[string]string
		}
	}
	tx := `{"purpose":"tx","mode":"spc","to":"` + bob + `","amount":9007199254740993,"shard":1,"dst":0}`
	start := func() begin {
		var b begin
		call("/api/authorize/begin", []byte(tx), 200, &b)
		return b
	}
	shown := func(b begin, edit func(map[string]any)) []byte {
		ch, _ := base64.RawURLEncoding.DecodeString(b.SPC.Challenge)
		p := map[string]any{"rpId": b.SPC.RPID, "topOrigin": origin, "payeeName": b.SPC.PayeeName,
			"total":      map[string]any{"currency": b.SPC.Total.Currency, "value": b.SPC.Total.Value},
			"instrument": map[string]any{"displayName": b.SPC.Instrument.DisplayName, "icon": b.SPC.Instrument.Icon}}
		if edit != nil {
			edit(p)
		}
		return phone.Assert("payment.get", ch, []byte("demo-user"), map[string]any{"payment": p})
	}
	finish := func(b begin, tamper string) string {
		return "/api/authorize/finish?ceremony=" + url.QueryEscape(b.Ceremony) + "&tamper=" + tamper
	}

	b := start()
	if b.SPC.PayeeName != bob || b.SPC.Total.Value != "9007199254740993" || b.SPC.Total.Currency != "GCK" ||
		b.SPC.Instrument.DisplayName != "GoChainKit shard 1 → shard 0 · fee 5 GCK · nonce 1" || b.SPC.Instrument.Icon != origin+"/spc-icon.png" {
		t.Fatalf("SPC request: %+v", b.SPC)
	}
	if b.TX.To != bob || b.TX.Native["payeeName"] != bob {
		t.Fatalf("page view: %+v", b.TX)
	}
	var ok struct {
		SPC          bool
		NodeAccepted bool
		TxID         string
	}
	resp := shown(b, nil)
	call(finish(b, "0"), resp, 200, &ok)
	if !ok.SPC || !ok.NodeAccepted || ok.TxID == "" {
		t.Fatalf("signed: %+v", ok)
	}
	call(finish(b, "0"), resp, 403, nil) // replay

	b = start() // the page changed the displayed amount
	call(finish(b, "0"), shown(b, func(m map[string]any) { m["total"] = map[string]any{"currency": "GCK", "value": "1"} }), 403, nil)
	b = start() // the server changes the amount after approval
	call(finish(b, "amount"), shown(b, nil), 403, nil)
	b = start() // the server changes the recipient after approval
	call(finish(b, "payee"), shown(b, nil), 403, nil)
	b = start() // an ordinary assertion cannot stand in for SPC
	ch, _ := base64.RawURLEncoding.DecodeString(b.SPC.Challenge)
	call(finish(b, "0"), phone.Assert("webauthn.get", ch, []byte("demo-user"), nil), 403, nil)

	var st struct{ Credentials []struct{ SPC bool } }
	res, err := http.Get(srv.URL + "/api/state")
	if err != nil {
		t.Fatal(err)
	}
	json.NewDecoder(res.Body).Decode(&st)
	res.Body.Close()
	if len(st.Credentials) != 1 || !st.Credentials[0].SPC {
		t.Fatalf("state: %+v", st)
	}
	res, err = http.Get(srv.URL + "/spc-icon.png")
	if err != nil || res.StatusCode != 200 || res.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("icon: %v %v", err, res)
	}
}
