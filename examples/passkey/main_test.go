package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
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
	const tx = `{"purpose":"tx","to":"bob","amount":10}`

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

	call("/api/revoke", []byte(`{"id":"`+b64(phone.ID)+`"}`), 200, nil)
	authorize(phone, tx, "0", 403)  // revoked
	authorize(backup, tx, "0", 200) // recovery path
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
