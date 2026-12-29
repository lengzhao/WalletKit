package spc_test

import (
	"context"
	"errors"
	"testing"

	"github.com/lengzhao/WalletKit/spc"
)

type transaction []byte

func (t transaction) Clone() transaction { return append(transaction(nil), t...) }
func (t transaction) SPC(chain string) (spc.SPCDisplay, error) {
	return spc.SPCDisplay{Challenge: t, PayeeName: chain}, nil
}

type device func(context.Context, spc.SPCDisplay) (spc.Assertion, error)

func (d device) Confirm(ctx context.Context, s spc.SPCDisplay) (spc.Assertion, error) {
	return d(ctx, s)
}

func TestFrozenPaymentAndDeviceCancellation(t *testing.T) {
	tx := transaction{1}
	calls := 0
	pay, err := spc.Prepare(tx, "network", 1, func(snapshot transaction, chain string, a spc.Assertion) (string, error) {
		calls++
		if snapshot[0] != 1 || chain != "network" || string(a.Signature) != "signature" {
			t.Fatal("snapshot changed")
		}
		return "sealed", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	tx[0] = 2
	pay.Transaction()[0] = 3
	pay.Challenge[0] = 4
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := device(func(_ context.Context, display spc.SPCDisplay) (spc.Assertion, error) {
		if display.Challenge[0] != 1 {
			t.Fatal("display changed")
		}
		display.Challenge[0] = 5
		cancel()
		return spc.Assertion{Signature: []byte("signature")}, nil
	})
	if result, err := pay.Sign(ctx, d); !errors.Is(err, context.Canceled) || result != "" || calls != 0 {
		t.Fatal("cancelled device reached sealing", err)
	}
	if result, err := pay.Finish(nil, nil, []byte("signature")); err != nil || result != "sealed" || calls != 1 {
		t.Fatal("invalid snapshot", err)
	}
}
