package walletkit

import (
	"context"
	"errors"
	"testing"
)

// Fake structured proof exercises the interface without a cryptographic scheme.
type proof struct{ ID, Message string }
type fake struct {
	calls int
	fail  error
}

func (f *fake) Sign(_ context.Context, b []byte) (proof, error) {
	f.calls++
	return proof{"test", string(b)}, f.fail
}
func (f *fake) SigningBytes(_ Account[string], tx string) ([]byte, error) {
	if tx == "invalid" {
		return nil, errors.New("invalid transaction")
	}
	return []byte(tx), nil
}
func (f *fake) Verify(a Account[string], tx string, p proof) error {
	if p.ID != a.Key || p.Message != tx {
		return errors.New("invalid proof")
	}
	return nil
}
func TestSign(t *testing.T) {
	f := new(fake)
	a := Account[string]{Key: "test"}
	ctx := context.Background()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Sign(cancelled, f, a, "ok", f); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, tx := range []string{"", "invalid"} {
		if _, err := Sign(ctx, f, a, tx, f); err == nil {
			t.Fatal("accepted invalid payload")
		}
	}
	if f.calls != 0 {
		t.Fatal("unexpected signing request")
	}
	if p, err := Sign(ctx, f, a, "ok", f); err != nil || p != (proof{"test", "ok"}) {
		t.Fatal(p, err)
	}
	f.fail = errors.New("declined")
	if p, err := Sign(ctx, f, a, "ok", f); !errors.Is(err, f.fail) || p != (proof{}) {
		t.Fatal(p, err)
	}
}

func TestSignClassifiesInvalidProof(t *testing.T) {
	f := new(fake)
	if _, err := Sign(context.Background(), f, Account[string]{Key: "other"}, "ok", f); !errors.Is(err, ErrInvalidProof) {
		t.Fatal(err)
	}
}
