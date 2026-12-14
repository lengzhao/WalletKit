package solana

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type vectorFile struct {
	Keys      map[string]string `json:"keys"`
	Blockhash string            `json:"blockhash"`
	Vectors   []struct {
		Name        string `json:"name"`
		Message     string `json:"message"`
		Transaction string `json:"transaction"`
	} `json:"vectors"`
}

func testKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("walletkit/solana/vector/" + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func testPub(name string) PublicKey { return PublicKey(testKey(name).Public().(ed25519.PublicKey)) }

var memoProgram = mustKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")

func mustKey(s string) PublicKey {
	k, err := ParsePublicKey(s)
	if err != nil {
		panic(err)
	}
	return k
}

// vectorCases rebuilds the inputs of testdata/gen/main.go.
func vectorCases(bh Hash) map[string]func() (*Message, error) {
	A, B, C, D, E, T, P := testPub("alice"), testPub("bob"), testPub("carol"), testPub("dave"), testPub("erin"), testPub("table"), testPub("program")
	complex := []Instruction{
		Transfer(A, B, 42),
		{Program: memoProgram, Accounts: []AccountMeta{{Key: C, Signer: true}}, Data: []byte("walletkit")},
		{Program: P, Accounts: []AccountMeta{{Key: D}, {Key: E, Writable: true}, {Key: D, Writable: true}, {Key: B}, {Key: C, Signer: true, Writable: true}}, Data: []byte{1, 2, 3}},
	}
	table := AddressTable{Key: T, Addresses: []PublicKey{E, B, D, memoProgram}}
	return map[string]func() (*Message, error){
		"legacy-transfer": func() (*Message, error) { return NewMessage(Legacy, A, bh, []Instruction{Transfer(A, B, 1_000_000)}) },
		"legacy-complex":  func() (*Message, error) { return NewMessage(Legacy, C, bh, complex) },
		"v0-transfer":     func() (*Message, error) { return NewMessage(V0, A, bh, []Instruction{Transfer(A, B, 1_000_000)}) },
		"v0-lookup":       func() (*Message, error) { return NewMessage(V0, C, bh, complex, table) },
	}
}

func loadVectors(t testing.TB) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func signAll(t testing.TB, m *Message) *Transaction {
	t.Helper()
	tx := NewTransaction(m)
	payload, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range m.Signers() {
		for _, name := range []string{"alice", "bob", "carol", "dave", "erin"} {
			if testPub(name) == k {
				if err := tx.SetSignature(k, ed25519.Sign(testKey(name), payload)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	return tx
}

func TestSolanaGoVectors(t *testing.T) {
	f := loadVectors(t)
	for name, want := range f.Keys {
		if got := testPub(name).String(); got != want {
			t.Fatalf("base58(%s) = %s, want %s", name, got, want)
		}
		if k, err := ParsePublicKey(want); err != nil || k != testPub(name) {
			t.Fatalf("parse %s: %v", want, err)
		}
	}
	bh, err := ParseHash(f.Blockhash)
	if err != nil {
		t.Fatal(err)
	}
	cases := vectorCases(bh)
	if len(f.Vectors) != len(cases) {
		t.Fatalf("%d vectors, %d cases", len(f.Vectors), len(cases))
	}
	for _, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			wantMsg, wantTx := unhex(t, v.Message), unhex(t, v.Transaction)
			m, err := cases[v.Name]()
			if err != nil {
				t.Fatal(err)
			}
			got, err := m.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, wantMsg) {
				t.Fatalf("message\n got %x\nwant %x", got, wantMsg)
			}
			parsed, err := ParseMessage(wantMsg)
			if err != nil {
				t.Fatal(err)
			}
			if again, _ := parsed.Marshal(); !bytes.Equal(again, wantMsg) {
				t.Fatal("parse/marshal round trip changed the message")
			}
			raw, err := signAll(t, m).Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(raw, wantTx) {
				t.Fatalf("transaction\n got %x\nwant %x", raw, wantTx)
			}
			tx, err := ParseTransaction(wantTx)
			if err != nil {
				t.Fatal(err)
			}
			if err := tx.Verify(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTamperedTransactionRejected(t *testing.T) {
	f := loadVectors(t)
	for _, v := range f.Vectors {
		raw := unhex(t, v.Transaction)
		sigEnd := 1 + 64*int(raw[0])
		for i := sigEnd; i < len(raw); i++ {
			b := bytes.Clone(raw)
			b[i] ^= 0x01
			if tx, err := ParseTransaction(b); err == nil && tx.Verify() == nil {
				t.Fatalf("%s: flipped byte %d still verifies", v.Name, i)
			}
		}
		// a corrupted signature fails as well
		b := bytes.Clone(raw)
		b[5] ^= 0x01
		if tx, err := ParseTransaction(b); err != nil || tx.Verify() == nil {
			t.Fatalf("%s: corrupted signature accepted (%v)", v.Name, err)
		}
	}
}

func TestCompactU16(t *testing.T) {
	for n, want := range map[int]string{0: "00", 127: "7f", 128: "8001", 255: "ff01", 16383: "ff7f", 16384: "808001", 65535: "ffff03"} {
		if got := hex.EncodeToString(appendLen(nil, n)); got != want {
			t.Errorf("encode %d = %s, want %s", n, got, want)
		}
		r := reader{b: unhex(t, want)}
		if got, err := r.length(); err != nil || got != n || len(r.b) != 0 {
			t.Errorf("decode %s = %d, %v", want, got, err)
		}
	}
	for _, bad := range []string{"8000", "ff00", "808000", "808080", "ffff04", "80"} {
		r := reader{b: unhex(t, bad)}
		if _, err := r.length(); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestBase58(t *testing.T) {
	if got := SystemProgram.String(); got != strings.Repeat("1", 32) {
		t.Fatalf("system program = %s", got)
	}
	if k, err := ParsePublicKey("11111111111111111111111111111111"); err != nil || k != SystemProgram {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "0", "O", "I", "l", "abc", "1GoaTGmxcp6JuPqS8hpqG7asmBe7Q25LvTr1WkMG8nFBZ"} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestMalformedMessages(t *testing.T) {
	f := loadVectors(t)
	legacy := unhex(t, f.Vectors[0].Message)
	v0 := unhex(t, f.Vectors[3].Message)
	edit := func(b []byte, fn func([]byte) []byte) []byte { return fn(bytes.Clone(b)) }
	cases := map[string][]byte{
		"trailing byte":        append(bytes.Clone(legacy), 0),
		"truncated":            legacy[:len(legacy)-1],
		"version 1":            edit(v0, func(b []byte) []byte { b[0] = 0x81; return b }),
		"no signatures":        edit(legacy, func(b []byte) []byte { b[0] = 0; return b }),
		"readonly fee payer":   edit(legacy, func(b []byte) []byte { b[1] = 1; return b }),
		"header too large":     edit(legacy, func(b []byte) []byte { b[2] = 3; return b }),
		"program is fee payer": edit(legacy, func(b []byte) []byte { b[len(b)-17] = 0; return b }),
		"program out of range": edit(legacy, func(b []byte) []byte { b[len(b)-17] = 3; return b }),
		"account out of range": edit(legacy, func(b []byte) []byte { b[len(b)-15] = 9; return b }),
		"duplicate key":        edit(legacy, func(b []byte) []byte { copy(b[4+32:4+64], b[4:4+32]); return b }),
	}
	for name, b := range cases {
		if _, err := ParseMessage(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	m, err := ParseMessage(v0)
	if err != nil {
		t.Fatal(err)
	}
	m.Lookups = append(m.Lookups, Lookup{Table: testPub("erin")})
	if _, err := m.Marshal(); err == nil {
		t.Error("accepted lookup that loads nothing")
	}
	if _, err := ParseTransaction(append([]byte{2}, make([]byte, 128)...)); err == nil {
		t.Error("accepted transaction without message")
	}
	if _, err := ParseTransaction(make([]byte, MaxTransactionSize+1)); err == nil {
		t.Error("accepted oversized transaction")
	}
	wrongCount := append([]byte{2}, make([]byte, 128)...)
	if _, err := ParseTransaction(append(wrongCount, legacy...)); err == nil {
		t.Error("accepted signature count mismatch")
	}
}

func TestNewMessageRejects(t *testing.T) {
	A, B := testPub("alice"), testPub("bob")
	bh := Hash{1}
	ix := []Instruction{Transfer(A, B, 1)}
	for name, fn := range map[string]func() (*Message, error){
		"no instructions":    func() (*Message, error) { return NewMessage(Legacy, A, bh, nil) },
		"no blockhash":       func() (*Message, error) { return NewMessage(Legacy, A, Hash{}, ix) },
		"no payer":           func() (*Message, error) { return NewMessage(Legacy, PublicKey{}, bh, ix) },
		"legacy with tables": func() (*Message, error) { return NewMessage(Legacy, A, bh, ix, AddressTable{Key: B}) },
		"unknown version":    func() (*Message, error) { return NewMessage(Version(7), A, bh, ix) },
	} {
		if _, err := fn(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParseTransaction(f *testing.F) {
	for _, v := range loadVectors(f).Vectors {
		f.Add(unhex(f, v.Transaction))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		tx, err := ParseTransaction(b)
		if err != nil {
			return
		}
		again, err := tx.Marshal()
		if err != nil {
			t.Fatalf("parsed transaction does not marshal: %v", err)
		}
		if !bytes.Equal(again, b) {
			t.Fatalf("non-canonical round trip\n in %x\nout %x", b, again)
		}
	})
}
