package main

import (
	"encoding/json"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"github.com/lengzhao/WalletKit/passkey"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
)

// Only the test binary supplies a virtual platform authenticator.
func TestWeb(t *testing.T) {
	if os.Getenv("C1_WEB") != "1" {
		t.Skip("requires Node 22 and local funded C1")
	}
	s := newServer()
	a := virtualauthn.New("localhost", origin)
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/virtual-create":
			var opts protocol.CredentialCreation
			if e := json.NewDecoder(r.Body).Decode(&opts); e != nil {
				http.Error(w, e.Error(), 400)
				return
			}
			w.Write(a.Create(&opts))
		case "/virtual-assert":
			var p passkey.PaymentRequest
			if e := json.NewDecoder(r.Body).Decode(&p); e != nil {
				http.Error(w, e.Error(), 400)
				return
			}
			w.Write(spcAssert(t, a, &p, nil, nil))
		default:
			r.Host = "localhost:18705"
			s.ServeHTTP(w, r)
		}
	}))
	defer h.Close()
	cmd := exec.CommandContext(t.Context(), "node", "web.test.mjs", h.URL)
	out, e := cmd.CombinedOutput()
	t.Log(string(out))
	if e != nil {
		t.Fatal(e)
	}
}
