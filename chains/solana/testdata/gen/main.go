// Command gen regenerates ../vectors.json with github.com/gagliardetto/solana-go.
// It lives in its own module so WalletKit does not depend on solana-go.
//
//	cd chains/solana/testdata/gen && go run . > ../vectors.json
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"

	solana "github.com/gagliardetto/solana-go"
	"github.com/gagliardetto/solana-go/programs/system"
)

func key(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("walletkit/solana/vector/" + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func pub(name string) solana.PublicKey {
	return solana.PublicKeyFromBytes(key(name).Public().(ed25519.PublicKey))
}

type vector struct {
	Name        string `json:"name"`
	Message     string `json:"message"`     // hex
	Transaction string `json:"transaction"` // hex, signed by all signers
}

type file struct {
	Generator string            `json:"generator"`
	Keys      map[string]string `json:"keys"`      // name -> base58 public key; seed = sha256("walletkit/solana/vector/"+name)
	Blockhash string            `json:"blockhash"` // base58
	Vectors   []vector          `json:"vectors"`
}

func main() {
	names := []string{"alice", "bob", "carol", "dave", "erin", "table", "program"}
	keys := map[string]string{}
	priv := map[solana.PublicKey]ed25519.PrivateKey{}
	for _, n := range names {
		keys[n] = pub(n).String()
		priv[pub(n)] = key(n)
	}
	bh := solana.Hash(sha256.Sum256([]byte("walletkit/solana/vector/blockhash")))
	A, B, C, D, E, T, P := pub("alice"), pub("bob"), pub("carol"), pub("dave"), pub("erin"), pub("table"), pub("program")
	memo := solana.MustPublicKeyFromBase58("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")
	transfer := system.NewTransferInstruction(1_000_000, A, B).Build()
	complex := []solana.Instruction{
		system.NewTransferInstruction(42, A, B).Build(),
		solana.NewInstruction(memo, solana.AccountMetaSlice{{PublicKey: C, IsSigner: true}}, []byte("walletkit")),
		solana.NewInstruction(P, solana.AccountMetaSlice{
			{PublicKey: D, IsWritable: false},
			{PublicKey: E, IsWritable: true},
			{PublicKey: D, IsWritable: true},
			{PublicKey: B, IsWritable: false},
			{PublicKey: C, IsSigner: true, IsWritable: true},
		}, []byte{1, 2, 3}),
	}
	tables := map[solana.PublicKey]solana.PublicKeySlice{T: {E, B, D, memo}}
	cases := []struct {
		name string
		ixs  []solana.Instruction
		opts []solana.TransactionOption
	}{
		{"legacy-transfer", []solana.Instruction{transfer}, nil},
		{"legacy-complex", complex, []solana.TransactionOption{solana.TransactionPayer(C)}},
		{"v0-transfer", []solana.Instruction{transfer}, []solana.TransactionOption{solana.TransactionMessageVersion(solana.MessageVersionV0)}},
		{"v0-lookup", complex, []solana.TransactionOption{solana.TransactionPayer(C), solana.TransactionMessageVersion(solana.MessageVersionV0), solana.TransactionAddressTables(tables)}},
	}
	var out []vector
	for _, c := range cases {
		tx, err := solana.NewTransaction(c.ixs, bh, c.opts...)
		if err != nil {
			log.Fatal(c.name, err)
		}
		msg, err := tx.Message.MarshalBinary()
		if err != nil {
			log.Fatal(c.name, err)
		}
		if _, err := tx.Sign(func(k solana.PublicKey) *solana.PrivateKey {
			p := solana.PrivateKey(priv[k])
			return &p
		}); err != nil {
			log.Fatal(c.name, err)
		}
		raw, err := tx.MarshalBinary()
		if err != nil {
			log.Fatal(c.name, err)
		}
		out = append(out, vector{c.name, hex.EncodeToString(msg), hex.EncodeToString(raw)})
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(file{"github.com/gagliardetto/solana-go v1.27.0", keys, bh.String(), out}); err != nil {
		log.Fatal(err)
	}
}
