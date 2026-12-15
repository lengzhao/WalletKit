package passkey_test

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"github.com/lengzhao/WalletKit/passkey"
	"github.com/lengzhao/WalletKit/signer/ed25519mem"
)

// browserPayment is the "payment" member a browser writes into SPC client
// data after showing req (CollectedClientAdditionalPaymentData).
func browserPayment(req *passkey.PaymentRequest, topOrigin string) map[string]any {
	m := map[string]any{
		"rpId": req.RPID, "topOrigin": topOrigin,
		"total":      map[string]any{"currency": req.Total.Currency, "value": req.Total.Value},
		"instrument": map[string]any{"displayName": req.Instrument.DisplayName, "icon": req.Instrument.Icon, "iconMustBeShown": req.Instrument.IconMustBeShown},
	}
	if req.PayeeName != "" {
		m["payeeName"] = req.PayeeName
	}
	if req.PayeeOrigin != "" {
		m["payeeOrigin"] = req.PayeeOrigin
	}
	return m
}

func spcAssert(t *testing.T, a *virtualauthn.Authenticator, req *passkey.PaymentRequest, user []byte, edit func(map[string]any)) []byte {
	t.Helper()
	ch, err := base64.RawURLEncoding.DecodeString(req.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	p := browserPayment(req, a.Origin)
	if edit != nil {
		edit(p)
	}
	return a.Assert("payment.get", ch, user, map[string]any{"payment": p})
}

func spcIntent(t *testing.T, a account, tx transfer) passkey.Intent {
	i := intentFor(t, a, tx)
	i.Payment = &passkey.PaymentDisplay{
		PayeeName: tx.To, Currency: "GCK", Value: "10",
		InstrumentName: "demo shard 1→1 · fee 1 GCK", InstrumentIcon: origin + "/spc-icon.png",
	}
	return i
}

func spcEnv(t *testing.T) (*env, *virtualauthn.Authenticator, account, *ed25519mem.Signer) {
	t.Helper()
	e := newEnv(t)
	dev := virtualauthn.New(rpID, origin)
	if err := e.register(dev, nil); err != nil {
		t.Fatal(err)
	}
	signer, pub, _ := ed25519mem.New()
	return e, dev, account{ChainID: "demo-1", Address: hex.EncodeToString(pub), Key: pub}, signer
}

func TestPaymentConfirmationSignsOnce(t *testing.T) {
	e, dev, acct, signer := spcEnv(t)
	tx := transfer{To: "8f3a" + "00112233445566778899aabbccddeeff00112233445566778899aabbccdd", Amount: 10, Nonce: 1}
	intent := spcIntent(t, acct, tx)
	id, req, err := e.svc.BeginPaymentConfirmation(e.ctx, e.loadUser(), intent)
	if err != nil {
		t.Fatal(err)
	}
	if req.PayeeName != tx.To || req.Total.Value != "10" || req.Total.Currency != "GCK" || !req.Instrument.IconMustBeShown ||
		len(req.CredentialIDs) != 1 || req.RPID != rpID || req.Timeout != (2*time.Minute).Milliseconds() {
		t.Fatalf("payment request does not carry the display: %+v", req)
	}
	auth, err := e.svc.FinishAuthorization(e.ctx, id, intent, spcAssert(t, dev, req, e.user, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !auth.SPC {
		t.Fatal("authorization not marked as SPC")
	}
	guarded := passkey.Guard(signer, auth)
	if _, err := walletkit.Sign(e.ctx, chain{}, acct, transfer{To: "mallory", Amount: 10, Nonce: 1}, guarded); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("guard signed another recipient: %v", err)
	}
	if _, err := walletkit.Sign(e.ctx, chain{}, acct, tx, guarded); err != nil {
		t.Fatal(err)
	}
	if _, err := walletkit.Sign(e.ctx, chain{}, acct, tx, guarded); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("guard signed twice: %v", err)
	}

	// A modified copy (e.g. SPC flag forged on an ordinary approval) is refused.
	plain, err := e.authorize(dev, intentFor(t, acct, transfer{To: "bob", Amount: 1, Nonce: 2}))
	if err != nil {
		t.Fatal(err)
	}
	if plain.SPC {
		t.Fatal("ordinary approval marked as SPC")
	}
	forged := *plain
	forged.SPC = true
	if _, err := walletkit.Sign(e.ctx, chain{}, acct, transfer{To: "bob", Amount: 1, Nonce: 2}, passkey.Guard(signer, &forged)); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("forged SPC flag accepted: %v", err)
	}
}

func TestPaymentConfirmationRejections(t *testing.T) {
	e, dev, acct, _ := spcEnv(t)
	tx := transfer{To: "bob-full-address", Amount: 10, Nonce: 1}
	intent := spcIntent(t, acct, tx)

	begin := func(i passkey.Intent) (string, *passkey.PaymentRequest) {
		t.Helper()
		id, req, err := e.svc.BeginPaymentConfirmation(e.ctx, e.loadUser(), i)
		if err != nil {
			t.Fatal(err)
		}
		return id, req
	}
	set := func(path ...string) func(string) func(map[string]any) {
		return func(v string) func(map[string]any) {
			return func(m map[string]any) {
				for _, k := range path[:len(path)-1] {
					m = m[k].(map[string]any)
				}
				m[path[len(path)-1]] = v
			}
		}
	}

	// The page (or an extension) changes what the browser shows: the client
	// data no longer repeats the transaction.
	for name, edit := range map[string]func(map[string]any){
		"displayed amount":     set("total", "value")("1"),
		"displayed currency":   set("total", "currency")("USD"),
		"displayed payee":      set("payeeName")("bob"),
		"displayed instrument": set("instrument", "displayName")("demo"),
		"displayed icon":       set("instrument", "icon")("https://evil.example/i.png"),
		"payee origin added":   set("payeeOrigin")("https://shop.example"),
		"payment rpId":         set("rpId")("evil.example.com"),
		"payment topOrigin":    set("topOrigin")("https://evil.example.com"),
		"no payment member":    func(m map[string]any) { clear(m) },
	} {
		id, req := begin(intent)
		resp := spcAssert(t, dev, req, e.user, edit)
		if name == "no payment member" {
			ch, _ := base64.RawURLEncoding.DecodeString(req.Challenge)
			resp = dev.Assert("payment.get", ch, e.user, nil)
		}
		_, err := e.svc.FinishAuthorization(e.ctx, id, intent, resp)
		if err == nil || !(errors.Is(err, walletkit.ErrUnauthorized) || errors.Is(err, walletkit.ErrInvalidProof)) {
			t.Fatalf("%s: got %v, want rejection", name, err)
		}
		t.Logf("%s: %v", name, err)
	}

	// The server is asked to sign something other than what was shown: the
	// amount or recipient in the payload, or the display, changed after approval.
	for name, mod := range map[string]func(passkey.Intent) passkey.Intent{
		"payload amount": func(i passkey.Intent) passkey.Intent {
			j := spcIntent(t, acct, transfer{To: tx.To, Amount: 1000, Nonce: 1})
			j.Payment = i.Payment
			return j
		},
		"payload recipient": func(i passkey.Intent) passkey.Intent {
			j := spcIntent(t, acct, transfer{To: "mallory", Amount: 10, Nonce: 1})
			j.Payment = i.Payment
			return j
		},
		"display amount": func(i passkey.Intent) passkey.Intent {
			d := *i.Payment
			d.Value = "1000"
			i.Payment = &d
			return i
		},
		"display dropped": func(i passkey.Intent) passkey.Intent { i.Payment = nil; return i },
	} {
		id, req := begin(intent)
		resp := spcAssert(t, dev, req, e.user, nil)
		_, err := e.svc.FinishAuthorization(e.ctx, id, mod(intent), resp)
		if !errors.Is(err, walletkit.ErrUnauthorized) {
			t.Fatalf("%s: got %v, want ErrUnauthorized", name, err)
		}
		t.Logf("%s: %v", name, err)
	}

	// An ordinary WebAuthn assertion over the same challenge cannot stand in
	// for SPC: requiring SPC is never silently downgraded.
	id, req := begin(intent)
	ch, _ := base64.RawURLEncoding.DecodeString(req.Challenge)
	if _, err := e.svc.FinishAuthorization(e.ctx, id, intent, dev.Assert("webauthn.get", ch, e.user, nil)); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("ordinary assertion completed SPC: %v", err)
	}
	// Nor can an SPC assertion complete an ordinary ceremony.
	pid, opts, err := e.svc.BeginAuthorization(e.ctx, e.loadUser(), intent)
	if err != nil {
		t.Fatal(err)
	}
	fake := &passkey.PaymentRequest{Challenge: base64.RawURLEncoding.EncodeToString(opts.Response.Challenge), RPID: rpID,
		PayeeName: intent.Payment.PayeeName, Total: passkey.PaymentAmount{Currency: "GCK", Value: "10"},
		Instrument: passkey.PaymentInstrument{DisplayName: intent.Payment.InstrumentName, Icon: intent.Payment.InstrumentIcon}}
	if _, err := e.svc.FinishAuthorization(e.ctx, pid, intent, spcAssert(t, dev, fake, e.user, nil)); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("SPC assertion completed an ordinary ceremony: %v", err)
	}

	// Replay of a successful assertion.
	id, req = begin(intent)
	resp := spcAssert(t, dev, req, e.user, nil)
	if _, err := e.svc.FinishAuthorization(e.ctx, id, intent, resp); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.FinishAuthorization(e.ctx, id, intent, resp); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("replay: %v", err)
	}

	// Wrong page origin in the client data.
	id, req = begin(intent)
	other := *dev
	other.Origin = "https://evil.example.com"
	if _, err := e.svc.FinishAuthorization(e.ctx, id, intent, spcAssert(t, &other, req, e.user, func(m map[string]any) { m["topOrigin"] = origin })); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("wrong origin: %v", err)
	}

	// No user verification.
	id, req = begin(intent)
	dev.NoUV = true
	if _, err := e.svc.FinishAuthorization(e.ctx, id, intent, spcAssert(t, dev, req, e.user, nil)); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("no UV: %v", err)
	}
	dev.NoUV = false

	// Expired: the dialog stayed open past the TTL.
	id, req = begin(intent)
	e.clock.t = e.clock.t.Add(3 * time.Minute)
	if _, err := e.svc.FinishAuthorization(e.ctx, id, intent, spcAssert(t, dev, req, e.user, nil)); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("expired: %v", err)
	}
}

// Cancelling the native dialog returns no assertion: nothing is approved and
// the guard refuses to sign.
func TestPaymentConfirmationCancelled(t *testing.T) {
	e, _, acct, signer := spcEnv(t)
	tx := transfer{To: "bob", Amount: 10, Nonce: 1}
	if _, _, err := e.svc.BeginPaymentConfirmation(e.ctx, e.loadUser(), spcIntent(t, acct, tx)); err != nil {
		t.Fatal(err)
	}
	if _, err := walletkit.Sign(e.ctx, chain{}, acct, tx, passkey.Guard(signer, nil)); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("signed without approval: %v", err)
	}
}

func TestPaymentDisplayValidation(t *testing.T) {
	e, _, acct, _ := spcEnv(t)
	good := spcIntent(t, acct, transfer{To: "bob", Amount: 10, Nonce: 1})
	for name, mod := range map[string]func(*passkey.PaymentDisplay){
		"lower-case currency": func(d *passkey.PaymentDisplay) { d.Currency = "gck" },
		"long currency":       func(d *passkey.PaymentDisplay) { d.Currency = "GCKX" },
		"negative value":      func(d *passkey.PaymentDisplay) { d.Value = "-1" },
		"exponent value":      func(d *passkey.PaymentDisplay) { d.Value = "1e3" },
		"no payee":            func(d *passkey.PaymentDisplay) { d.PayeeName = "" },
		"http payee origin":   func(d *passkey.PaymentDisplay) { d.PayeeName, d.PayeeOrigin = "", "http://shop.example" },
		"no instrument":       func(d *passkey.PaymentDisplay) { d.InstrumentName = "" },
		"relative icon":       func(d *passkey.PaymentDisplay) { d.InstrumentIcon = "/icon.png" },
	} {
		i := good
		d := *good.Payment
		mod(&d)
		i.Payment = &d
		if _, _, err := e.svc.BeginPaymentConfirmation(e.ctx, e.loadUser(), i); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	i := good
	i.Payment = nil
	if _, _, err := e.svc.BeginPaymentConfirmation(e.ctx, e.loadUser(), i); err == nil {
		t.Fatal("SPC without display accepted")
	}
}

func TestPaymentRegistrationOptions(t *testing.T) {
	e := newEnv(t)
	_, opts, err := e.svc.BeginPaymentRegistration(e.ctx, e.user, nil)
	if err != nil {
		t.Fatal(err)
	}
	pk := opts.Response
	if v, ok := pk.Extensions.Extra["payment"].(map[string]any); !ok || v["isPayment"] != true {
		t.Fatalf("payment extension missing: %+v", pk.Extensions)
	}
	sel := pk.AuthenticatorSelection
	if sel.AuthenticatorAttachment != "platform" || sel.ResidentKey != "required" || sel.UserVerification != "required" {
		t.Fatalf("selection: %+v", sel)
	}
	dev := virtualauthn.New(rpID, origin)
	id, opts, err := e.svc.BeginPaymentRegistration(e.ctx, e.user, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.FinishRegistration(e.ctx, id, dev.Create(opts)); err != nil {
		t.Fatal(err)
	}
}
