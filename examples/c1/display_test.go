//go:build gckdisplay

package main

import (
	"github.com/lengzhao/GoChainKit/model/account"
	"testing"
)

func TestLocalSPCBrand(t *testing.T) {
	if account.SPCInstrumentBrand != "GCK" {
		t.Fatal("expected GCK payment instrument")
	}
}
