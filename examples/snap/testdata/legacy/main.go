package main

import (
	"fmt"
	w "github.com/lengzhao/WalletKit/chains/gochainkit"
	"os"
	"strings"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	var data, address string
	_, e := fmt.Fscan(os.Stdin, &data, &address)
	must(e)
	t, e := (w.Signed{Data: data}).Decode()
	must(e)
	p := &w.Platform{Platform: "local", Shards: []w.Shard{{ID: 0, Chain: "01", Network: "test0"}, {ID: 1, Chain: strings.Repeat("41", 32), Network: "test1"}}}
	p.Shards[1].Fees.Transfer = 3
	a, e := p.NewAccount(t.PublicKey)
	must(e)
	if a.Address != address || t.Nonce != 256 || *t.Shard != 1 || t.Amount != 17 || t.Fee != 3 || fmt.Sprintf("%x", t.To) != strings.Repeat("05", 32) {
		panic("wrong transfer")
	}
	ad := w.Adapter{P: p}
	signed, e := ad.Seal(a, t, t.Signature)
	must(e)
	if signed.Data != data {
		panic("different encoding")
	}
	t.Amount++
	if ad.Verify(a, t, t.Signature) == nil {
		panic("tamper accepted")
	}
	fmt.Print(signed.ID)
}
