package passkey_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"github.com/lengzhao/WalletKit/passkey"
	"github.com/lengzhao/WalletKit/signer/ed25519mem"
)

const (
	rpID   = "wallet.example.com"
	origin = "https://wallet.example.com"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type env struct {
	t     *testing.T
	ctx   context.Context
	store *passkey.MemStore
	svc   *passkey.Service
	clock *clock
	user  []byte
}

func newEnv(t *testing.T) *env {
	t.Helper()
	c := &clock{time.Unix(1_800_000_000, 0)}
	store := passkey.NewMemStore()
	svc, err := passkey.New(passkey.Config{RPID: rpID, RPDisplayName: "WalletKit", RPOrigins: []string{origin}, Now: c.now}, store)
	if err != nil {
		t.Fatal(err)
	}
	user := []byte("user-0001")
	store.PutUser(passkey.User{ID: user, Name: "alice", DisplayName: "Alice"})
	return &env{t, context.Background(), store, svc, c, user}
}

func (e *env) loadUser() *passkey.User {
	u, err := e.store.User(e.ctx, e.user)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *env) register(a *virtualauthn.Authenticator, approval *passkey.Authorization) error {
	id, opts, err := e.svc.BeginRegistration(e.ctx, e.loadUser(), approval)
	if err != nil {
		return err
	}
	_, err = e.svc.FinishRegistration(e.ctx, id, a.Create(opts))
	return err
}

func (e *env) authorize(a *virtualauthn.Authenticator, intent passkey.Intent) (*passkey.Authorization, error) {
	id, opts, err := e.svc.BeginAuthorization(e.ctx, e.loadUser(), intent)
	if err != nil {
		return nil, err
	}
	return e.svc.FinishAuthorization(e.ctx, id, intent, a.Get(opts, e.user))
}

// transfer adapter mirroring examples/transfer.
type account = walletkit.Account[ed25519.PublicKey]
type transfer struct {
	To     string
	Amount uint64
	Nonce  uint64
}
type chain struct{}

func (chain) SigningBytes(a account, t transfer) ([]byte, error) {
	if t.Amount == 0 {
		return nil, errors.New("zero amount")
	}
	return json.Marshal(struct {
		Domain, ChainID, From string
		T                     transfer
	}{"walletkit/test/transfer/v1", a.ChainID, a.Address, t})
}
func (c chain) Verify(a account, t transfer, p []byte) error {
	b, err := c.SigningBytes(a, t)
	if err != nil {
		return err
	}
	return ed25519mem.Verify(a.Key, b, p)
}

func intentFor(t *testing.T, a account, tx transfer) passkey.Intent {
	b, err := chain{}.SigningBytes(a, tx)
	if err != nil {
		t.Fatal(err)
	}
	return passkey.Intent{ChainID: a.ChainID, Account: a.Address, Payload: b, Summary: fmt.Sprintf("Send %d to %s", tx.Amount, tx.To)}
}

func wantUnauthorized(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("want ErrUnauthorized, got %v", err)
	}
}

func TestAuthorizeThenSign(t *testing.T) {
	e := newEnv(t)
	dev := virtualauthn.New(rpID, origin)
	if err := e.register(dev, nil); err != nil {
		t.Fatal(err)
	}
	signer, pub, _ := ed25519mem.New()
	acct := account{ChainID: "demo-1", Address: hex.EncodeToString(pub), Key: pub}
	tx := transfer{To: "bob", Amount: 10, Nonce: 1}

	auth, err := e.authorize(dev, intentFor(t, acct, tx))
	if err != nil {
		t.Fatal(err)
	}
	guarded := passkey.Guard(signer, auth)
	if _, err := walletkit.Sign(e.ctx, chain{}, acct, transfer{To: "mallory", Amount: 10, Nonce: 1}, guarded); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("guard signed a different transaction: %v", err)
	}
	if _, err := walletkit.Sign(e.ctx, chain{}, acct, tx, guarded); err != nil {
		t.Fatal(err)
	}
	if _, err := walletkit.Sign(e.ctx, chain{}, acct, tx, guarded); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("guard signed twice: %v", err)
	}
	if u := e.loadUser(); u.Credentials[0].Authenticator.SignCount != 1 {
		t.Fatalf("sign count not persisted: %d", u.Credentials[0].Authenticator.SignCount)
	}
}

func TestRejections(t *testing.T) {
	_, pub, _ := ed25519mem.New()
	acct := account{ChainID: "demo-1", Address: hex.EncodeToString(pub), Key: pub}
	approved := intentFor(t, acct, transfer{To: "bob", Amount: 10, Nonce: 1})

	cases := map[string]func(e *env, dev *virtualauthn.Authenticator) error{
		"tampered amount": func(e *env, dev *virtualauthn.Authenticator) error {
			id, opts, _ := e.svc.BeginAuthorization(e.ctx, e.loadUser(), approved)
			_, err := e.svc.FinishAuthorization(e.ctx, id, intentFor(t, acct, transfer{To: "bob", Amount: 1000, Nonce: 1}), dev.Get(opts, e.user))
			return err
		},
		"tampered summary": func(e *env, dev *virtualauthn.Authenticator) error {
			id, opts, _ := e.svc.BeginAuthorization(e.ctx, e.loadUser(), approved)
			changed := approved
			changed.Summary = "Send 10 to alice"
			_, err := e.svc.FinishAuthorization(e.ctx, id, changed, dev.Get(opts, e.user))
			return err
		},
		"tampered chain": func(e *env, dev *virtualauthn.Authenticator) error {
			id, opts, _ := e.svc.BeginAuthorization(e.ctx, e.loadUser(), approved)
			changed := approved
			changed.ChainID = "demo-2"
			_, err := e.svc.FinishAuthorization(e.ctx, id, changed, dev.Get(opts, e.user))
			return err
		},
		"replayed ceremony": func(e *env, dev *virtualauthn.Authenticator) error {
			id, opts, _ := e.svc.BeginAuthorization(e.ctx, e.loadUser(), approved)
			resp := dev.Get(opts, e.user)
			if _, err := e.svc.FinishAuthorization(e.ctx, id, approved, resp); err != nil {
				return fmt.Errorf("first use failed: %v", err)
			}
			_, err := e.svc.FinishAuthorization(e.ctx, id, approved, resp)
			return err
		},
		"assertion replayed into new ceremony": func(e *env, dev *virtualauthn.Authenticator) error {
			_, opts, _ := e.svc.BeginAuthorization(e.ctx, e.loadUser(), approved)
			resp := dev.Get(opts, e.user)
			id2, _, _ := e.svc.BeginAuthorization(e.ctx, e.loadUser(), approved)
			_, err := e.svc.FinishAuthorization(e.ctx, id2, approved, resp)
			return err
		},
		"wrong origin": func(e *env, dev *virtualauthn.Authenticator) error {
			dev.Origin = "https://wallet.example.com.evil.test"
			_, err := e.authorize(dev, approved)
			return err
		},
		"wrong rp id": func(e *env, dev *virtualauthn.Authenticator) error {
			dev.RPID = "evil.test"
			_, err := e.authorize(dev, approved)
			return err
		},
		"no user verification": func(e *env, dev *virtualauthn.Authenticator) error {
			dev.NoUV = true
			_, err := e.authorize(dev, approved)
			return err
		},
		"expired": func(e *env, dev *virtualauthn.Authenticator) error {
			id, opts, _ := e.svc.BeginAuthorization(e.ctx, e.loadUser(), approved)
			e.clock.t = e.clock.t.Add(3 * time.Minute)
			_, err := e.svc.FinishAuthorization(e.ctx, id, approved, dev.Get(opts, e.user))
			return err
		},
		"cloned authenticator": func(e *env, dev *virtualauthn.Authenticator) error {
			if _, err := e.authorize(dev, approved); err != nil {
				return fmt.Errorf("first use failed: %v", err)
			}
			dev.Count = 0 // clone restarts at the old counter
			_, err := e.authorize(dev, approved)
			return err
		},
		"revoked": func(e *env, dev *virtualauthn.Authenticator) error {
			id, opts, _ := e.svc.BeginAuthorization(e.ctx, e.loadUser(), approved)
			if err := e.svc.Revoke(e.ctx, e.user, dev.ID); err != nil {
				return fmt.Errorf("revoke: %v", err)
			}
			_, err := e.svc.FinishAuthorization(e.ctx, id, approved, dev.Get(opts, e.user))
			return err
		},
		"unregistered key": func(e *env, dev *virtualauthn.Authenticator) error {
			other := virtualauthn.New(rpID, origin)
			other.ID = dev.ID // same credential ID, different key
			_, err := e.authorize(other, approved)
			return err
		},
		"registration ceremony used for authorization": func(e *env, dev *virtualauthn.Authenticator) error {
			id, _, err := e.svc.BeginRegistration(e.ctx, &passkey.User{ID: e.user}, nil)
			if err != nil {
				return fmt.Errorf("begin: %v", err)
			}
			_, opts, _ := e.svc.BeginAuthorization(e.ctx, e.loadUser(), approved)
			_, err = e.svc.FinishAuthorization(e.ctx, id, approved, dev.Get(opts, e.user))
			return err
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			dev := virtualauthn.New(rpID, origin)
			if err := e.register(dev, nil); err != nil {
				t.Fatal(err)
			}
			err := run(e, dev)
			t.Log(err)
			wantUnauthorized(t, err)
		})
	}
}

func TestRegistrationRequiresUV(t *testing.T) {
	e := newEnv(t)
	dev := virtualauthn.New(rpID, origin)
	dev.NoUV = true
	if err := e.register(dev, nil); err == nil {
		t.Fatal("registered passkey without user verification")
	}
}

func TestBackupPasskeyRecovery(t *testing.T) {
	e := newEnv(t)
	phone, key := virtualauthn.New(rpID, origin), virtualauthn.New(rpID, origin)
	if err := e.register(phone, nil); err != nil {
		t.Fatal(err)
	}
	// A second passkey needs approval from the first one.
	wantUnauthorized(t, e.register(key, nil))
	approval, err := e.authorize(phone, passkey.RegistrationIntent(e.user))
	if err != nil {
		t.Fatal(err)
	}
	// An approval for a transaction cannot be reused to add a passkey.
	_, pub, _ := ed25519mem.New()
	acct := account{ChainID: "demo-1", Address: hex.EncodeToString(pub), Key: pub}
	txApproval, err := e.authorize(phone, intentFor(t, acct, transfer{To: "bob", Amount: 1}))
	if err != nil {
		t.Fatal(err)
	}
	wantUnauthorized(t, e.register(key, txApproval))
	if err := e.register(key, approval); err != nil {
		t.Fatal(err)
	}
	// The same authenticator cannot be enrolled twice.
	approval2, _ := e.authorize(phone, passkey.RegistrationIntent(e.user))
	if err := e.register(key, approval2); err == nil {
		t.Fatal("registered the same credential twice")
	}

	// Phone lost: revoke it with the backup key, then keep transacting.
	if err := e.svc.Revoke(e.ctx, e.user, phone.ID); err != nil {
		t.Fatal(err)
	}
	intent := intentFor(t, acct, transfer{To: "bob", Amount: 2})
	if _, err := e.authorize(phone, intent); err == nil {
		t.Fatal("revoked passkey still authorizes")
	}
	if _, err := e.authorize(key, intent); err != nil {
		t.Fatal(err)
	}
	// Revoking the last passkey leaves the account without passkey access.
	if err := e.svc.Revoke(e.ctx, e.user, key.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.BeginAuthorization(e.ctx, e.loadUser(), intent); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatal(err)
	}
}

func TestIntentValidation(t *testing.T) {
	e := newEnv(t)
	dev := virtualauthn.New(rpID, origin)
	if err := e.register(dev, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.BeginAuthorization(e.ctx, e.loadUser(), passkey.Intent{ChainID: "x", Account: "y"}); err == nil {
		t.Fatal("accepted empty payload")
	}
}
