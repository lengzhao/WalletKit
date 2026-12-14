// Package solana encodes Solana legacy and v0 transaction messages, verifies
// Ed25519 signatures and talks to a cluster over JSON-RPC.
//
// It depends only on the standard library. Encoding matches the Solana
// runtime and is checked against vectors from github.com/gagliardetto/solana-go
// (see testdata/gen).
package solana

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/big"
	"slices"
)

// MaxTransactionSize is the largest serialized transaction a cluster accepts
// (PACKET_DATA_SIZE).
const MaxTransactionSize = 1232

// PublicKey is an Ed25519 public key or program address.
type PublicKey [32]byte

// Hash is a blockhash.
type Hash [32]byte

// Signature is an Ed25519 signature. The first signature of a transaction is
// its ID.
type Signature [64]byte

// SystemProgram is the native system program (11111111111111111111111111111111).
var SystemProgram PublicKey

func (k PublicKey) String() string { return encodeBase58(k[:]) }
func (h Hash) String() string      { return encodeBase58(h[:]) }
func (s Signature) String() string { return encodeBase58(s[:]) }

func (k PublicKey) MarshalText() ([]byte, error) { return []byte(k.String()), nil }
func (k *PublicKey) UnmarshalText(b []byte) (err error) {
	*k, err = ParsePublicKey(string(b))
	return err
}

// ParsePublicKey decodes a base58 address.
func ParsePublicKey(s string) (PublicKey, error) {
	var k PublicKey
	return k, decodeFixed(s, k[:], "public key")
}

// ParseHash decodes a base58 blockhash.
func ParseHash(s string) (Hash, error) {
	var h Hash
	return h, decodeFixed(s, h[:], "hash")
}

// ParseSignature decodes a base58 signature (transaction ID).
func ParseSignature(s string) (Signature, error) {
	var sig Signature
	return sig, decodeFixed(s, sig[:], "signature")
}

// ParseSecretKey decodes a base58 64-byte secret key (seed followed by public
// key), the format Phantom exports, and checks that both halves match.
func ParseSecretKey(s string) (ed25519.PrivateKey, error) {
	raw := make([]byte, ed25519.PrivateKeySize)
	if err := decodeFixed(s, raw, "secret key"); err != nil {
		return nil, err
	}
	key := ed25519.NewKeyFromSeed(raw[:32])
	if !bytes.Equal(key, raw) {
		return nil, errors.New("invalid secret key: public half does not match seed")
	}
	return key, nil
}

func decodeFixed(s string, dst []byte, what string) error {
	b, err := decodeBase58(s)
	if err != nil {
		return fmt.Errorf("invalid %s: %w", what, err)
	}
	if len(b) != len(dst) {
		return fmt.Errorf("invalid %s: %d bytes, want %d", what, len(b), len(dst))
	}
	copy(dst, b)
	return nil
}

// AccountMeta is an account referenced by an instruction.
type AccountMeta struct {
	Key      PublicKey
	Signer   bool
	Writable bool
}

// Instruction is an uncompiled program call.
type Instruction struct {
	Program  PublicKey
	Accounts []AccountMeta
	Data     []byte
}

// Transfer returns a system program transfer of lamports from one account to another.
func Transfer(from, to PublicKey, lamports uint64) Instruction {
	data := make([]byte, 12)
	data[0] = 2 // SystemInstruction::Transfer, u32 little endian
	for i := range 8 {
		data[4+i] = byte(lamports >> (8 * i))
	}
	return Instruction{
		Program:  SystemProgram,
		Accounts: []AccountMeta{{Key: from, Signer: true, Writable: true}, {Key: to, Writable: true}},
		Data:     data,
	}
}

// Version selects the message format.
type Version uint8

const (
	Legacy Version = iota
	V0
)

func (v Version) String() string {
	switch v {
	case Legacy:
		return "legacy"
	case V0:
		return "v0"
	}
	return fmt.Sprintf("Version(%d)", uint8(v))
}

// Header counts the signer and read-only accounts at the start of AccountKeys.
type Header struct {
	RequiredSignatures uint8
	ReadonlySigned     uint8
	ReadonlyUnsigned   uint8
}

// CompiledInstruction refers to accounts by index into the message's account list.
type CompiledInstruction struct {
	ProgramIndex uint8
	Accounts     []uint8
	Data         []byte
}

// Lookup loads accounts from an address lookup table (v0 only).
type Lookup struct {
	Table    PublicKey
	Writable []uint8
	Readonly []uint8
}

// AddressTable is the content of an on-chain address lookup table, used when
// compiling a v0 message.
type AddressTable struct {
	Key       PublicKey
	Addresses []PublicKey
}

// Message is the part of a transaction that signers sign.
type Message struct {
	Version         Version
	Header          Header
	AccountKeys     []PublicKey // static keys; signers come first
	RecentBlockhash Hash
	Instructions    []CompiledInstruction
	Lookups         []Lookup // v0 only
}

// NewMessage compiles instructions into a message paid by payer. Accounts are
// ordered payer first, then writable signers, read-only signers, writable and
// read-only non-signers, each group sorted by key bytes (as the Solana SDK and
// github.com/gagliardetto/solana-go do).
// With version V0, non-signer accounts found in tables are loaded through
// lookups instead of being listed statically.
func NewMessage(version Version, payer PublicKey, blockhash Hash, instructions []Instruction, tables ...AddressTable) (*Message, error) {
	if version != Legacy && version != V0 {
		return nil, fmt.Errorf("unsupported message version %v", version)
	}
	if len(tables) > 0 && version != V0 {
		return nil, errors.New("address lookup tables require a v0 message")
	}
	if len(instructions) == 0 {
		return nil, errors.New("message needs at least one instruction")
	}
	if payer == (PublicKey{}) || blockhash == (Hash{}) {
		return nil, errors.New("payer and recent blockhash are required")
	}

	// Merge flags per key, then order signers first, writable first, and by
	// key bytes within each group, as the Solana SDK does.
	flags := map[PublicKey]AccountMeta{payer: {Key: payer, Signer: true, Writable: true}}
	var programs []PublicKey
	for _, ix := range instructions {
		for _, a := range ix.Accounts {
			f := flags[a.Key]
			flags[a.Key] = AccountMeta{Key: a.Key, Signer: f.Signer || a.Signer, Writable: f.Writable || a.Writable}
		}
		if !slices.Contains(programs, ix.Program) {
			programs = append(programs, ix.Program)
		}
		if _, ok := flags[ix.Program]; !ok {
			flags[ix.Program] = AccountMeta{Key: ix.Program}
		}
	}
	var keys []AccountMeta
	for k, f := range flags {
		if k != payer {
			keys = append(keys, f)
		}
	}
	slices.SortFunc(keys, func(a, b AccountMeta) int {
		switch {
		case a.Signer != b.Signer:
			return boolOrder(a.Signer)
		case a.Writable != b.Writable:
			return boolOrder(a.Writable)
		}
		return bytes.Compare(a.Key[:], b.Key[:])
	})
	keys = append([]AccountMeta{flags[payer]}, keys...)

	type slot struct {
		table PublicKey
		index uint8
	}
	sorted := slices.Clone(tables)
	slices.SortFunc(sorted, func(a, b AddressTable) int { return bytes.Compare(a.Key[:], b.Key[:]) })
	inTable := map[PublicKey]slot{}
	for _, t := range sorted {
		if len(t.Addresses) > 256 {
			return nil, fmt.Errorf("address table %s has more than 256 entries", t.Key)
		}
		for i, a := range t.Addresses {
			if _, ok := inTable[a]; !ok {
				inTable[a] = slot{t.Key, uint8(i)}
			}
		}
	}

	m := &Message{Version: version, RecentBlockhash: blockhash}
	type loaded struct {
		lookup             Lookup
		writable, readonly []PublicKey
	}
	byTable := map[PublicKey]*loaded{}
	for i, k := range keys {
		if s, ok := inTable[k.Key]; ok && i > 0 && !k.Signer && !slices.Contains(programs, k.Key) {
			l := byTable[s.table]
			if l == nil {
				l = &loaded{lookup: Lookup{Table: s.table}}
				byTable[s.table] = l
			}
			if k.Writable {
				l.lookup.Writable = append(l.lookup.Writable, s.index)
				l.writable = append(l.writable, k.Key)
			} else {
				l.lookup.Readonly = append(l.lookup.Readonly, s.index)
				l.readonly = append(l.readonly, k.Key)
			}
			continue
		}
		m.AccountKeys = append(m.AccountKeys, k.Key)
		switch {
		case k.Signer:
			m.Header.RequiredSignatures++
			if !k.Writable {
				m.Header.ReadonlySigned++
			}
		case !k.Writable:
			m.Header.ReadonlyUnsigned++
		}
	}
	all := slices.Clone(m.AccountKeys)
	var readonly []PublicKey
	for _, t := range sorted {
		if l := byTable[t.Key]; l != nil {
			m.Lookups = append(m.Lookups, l.lookup)
			all = append(all, l.writable...)
			readonly = append(readonly, l.readonly...)
			delete(byTable, t.Key) // a table listed twice is used once
		}
	}
	all = append(all, readonly...)
	if len(all) > 256 {
		return nil, fmt.Errorf("message references %d accounts, limit is 256", len(all))
	}
	index := func(k PublicKey) uint8 { return uint8(slices.Index(all, k)) }
	for _, ix := range instructions {
		ci := CompiledInstruction{ProgramIndex: index(ix.Program), Data: slices.Clone(ix.Data)}
		for _, a := range ix.Accounts {
			ci.Accounts = append(ci.Accounts, index(a.Key))
		}
		m.Instructions = append(m.Instructions, ci)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

func boolOrder(first bool) int {
	if first {
		return -1
	}
	return 1
}

// Signers returns the accounts whose signatures the message requires, in
// signature order.
func (m *Message) Signers() []PublicKey {
	n := min(int(m.Header.RequiredSignatures), len(m.AccountKeys))
	return slices.Clone(m.AccountKeys[:n])
}

// SignerIndex returns the signature slot of key, or -1 if key is not a signer.
func (m *Message) SignerIndex(key PublicKey) int {
	return slices.Index(m.Signers(), key)
}

// Validate applies the runtime's sanitize rules that can be checked without
// loading lookup tables.
func (m *Message) Validate() error {
	h := m.Header
	n := len(m.AccountKeys)
	switch {
	case m.Version != Legacy && m.Version != V0:
		return fmt.Errorf("unsupported message version %v", m.Version)
	case m.Version == Legacy && len(m.Lookups) > 0:
		return errors.New("legacy message cannot use lookup tables")
	case h.RequiredSignatures == 0:
		return errors.New("message needs a fee payer signature")
	case h.ReadonlySigned >= h.RequiredSignatures:
		return errors.New("fee payer must be writable")
	case int(h.RequiredSignatures)+int(h.ReadonlyUnsigned) > n:
		return errors.New("header counts exceed account keys")
	case m.RecentBlockhash == (Hash{}):
		return errors.New("missing recent blockhash")
	case len(m.Instructions) == 0:
		return errors.New("message has no instructions")
	}
	seen := make(map[PublicKey]bool, n)
	for _, k := range m.AccountKeys {
		if seen[k] {
			return fmt.Errorf("account %s listed twice", k)
		}
		seen[k] = true
	}
	total := n
	for _, l := range m.Lookups {
		if len(l.Writable)+len(l.Readonly) == 0 {
			return fmt.Errorf("lookup table %s loads no accounts", l.Table)
		}
		total += len(l.Writable) + len(l.Readonly)
	}
	if total > 256 {
		return fmt.Errorf("message references %d accounts, limit is 256", total)
	}
	for i, ix := range m.Instructions {
		if ix.ProgramIndex == 0 || int(ix.ProgramIndex) >= n {
			return fmt.Errorf("instruction %d: invalid program index %d", i, ix.ProgramIndex)
		}
		for _, a := range ix.Accounts {
			if int(a) >= total {
				return fmt.Errorf("instruction %d: account index %d out of range", i, a)
			}
		}
	}
	return nil
}

// Marshal returns the wire encoding, which is also the signing payload.
func (m *Message) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	var b []byte
	if m.Version == V0 {
		b = append(b, 0x80)
	}
	b = append(b, m.Header.RequiredSignatures, m.Header.ReadonlySigned, m.Header.ReadonlyUnsigned)
	b = appendLen(b, len(m.AccountKeys))
	for _, k := range m.AccountKeys {
		b = append(b, k[:]...)
	}
	b = append(b, m.RecentBlockhash[:]...)
	b = appendLen(b, len(m.Instructions))
	for _, ix := range m.Instructions {
		b = append(b, ix.ProgramIndex)
		b = appendLen(b, len(ix.Accounts))
		b = append(b, ix.Accounts...)
		b = appendLen(b, len(ix.Data))
		b = append(b, ix.Data...)
	}
	if m.Version == V0 {
		b = appendLen(b, len(m.Lookups))
		for _, l := range m.Lookups {
			b = append(b, l.Table[:]...)
			b = appendLen(b, len(l.Writable))
			b = append(b, l.Writable...)
			b = appendLen(b, len(l.Readonly))
			b = append(b, l.Readonly...)
		}
	}
	return b, nil
}

// ParseMessage decodes a legacy or v0 message. Trailing bytes are rejected.
func ParseMessage(b []byte) (*Message, error) {
	r := reader{b: b}
	m, err := r.message()
	if err != nil {
		return nil, err
	}
	if len(r.b) != 0 {
		return nil, errors.New("trailing bytes after message")
	}
	return m, nil
}

// Transaction is a message with one signature slot per required signer.
// Unfilled slots are zero.
type Transaction struct {
	Signatures []Signature
	Message    *Message
}

// NewTransaction returns an unsigned transaction for m.
func NewTransaction(m *Message) *Transaction {
	return &Transaction{Signatures: make([]Signature, m.Header.RequiredSignatures), Message: m}
}

// ID returns the first signature, which identifies the transaction on chain.
func (t *Transaction) ID() Signature {
	if len(t.Signatures) == 0 {
		return Signature{}
	}
	return t.Signatures[0]
}

// SetSignature verifies sig for key and stores it in key's slot.
func (t *Transaction) SetSignature(key PublicKey, sig []byte) error {
	i := t.Message.SignerIndex(key)
	if i < 0 || i >= len(t.Signatures) {
		return fmt.Errorf("%s is not a signer of this transaction", key)
	}
	payload, err := t.Message.Marshal()
	if err != nil {
		return err
	}
	if err := verify(key, payload, sig); err != nil {
		return err
	}
	copy(t.Signatures[i][:], sig)
	return nil
}

// Verify checks that every required signature is present and valid.
func (t *Transaction) Verify() error {
	payload, err := t.Message.Marshal()
	if err != nil {
		return err
	}
	signers := t.Message.Signers()
	if len(t.Signatures) != len(signers) {
		return fmt.Errorf("transaction has %d signatures, message requires %d", len(t.Signatures), len(signers))
	}
	for i, k := range signers {
		if err := verify(k, payload, t.Signatures[i][:]); err != nil {
			return fmt.Errorf("signature %d (%s): %w", i, k, err)
		}
	}
	return nil
}

// Marshal returns the wire encoding. Missing signatures are encoded as zeros.
func (t *Transaction) Marshal() ([]byte, error) {
	msg, err := t.Message.Marshal()
	if err != nil {
		return nil, err
	}
	if len(t.Signatures) != int(t.Message.Header.RequiredSignatures) {
		return nil, fmt.Errorf("transaction has %d signatures, message requires %d", len(t.Signatures), t.Message.Header.RequiredSignatures)
	}
	b := appendLen(nil, len(t.Signatures))
	for _, s := range t.Signatures {
		b = append(b, s[:]...)
	}
	b = append(b, msg...)
	if len(b) > MaxTransactionSize {
		return nil, fmt.Errorf("transaction is %d bytes, limit is %d", len(b), MaxTransactionSize)
	}
	return b, nil
}

// ParseTransaction decodes a wire transaction without checking signatures.
func ParseTransaction(b []byte) (*Transaction, error) {
	if len(b) > MaxTransactionSize {
		return nil, fmt.Errorf("transaction is %d bytes, limit is %d", len(b), MaxTransactionSize)
	}
	r := reader{b: b}
	n, err := r.length()
	if err != nil {
		return nil, err
	}
	sigs := make([]Signature, n)
	for i := range sigs {
		s, err := r.take(64)
		if err != nil {
			return nil, err
		}
		copy(sigs[i][:], s)
	}
	m, err := r.message()
	if err != nil {
		return nil, err
	}
	if len(r.b) != 0 {
		return nil, errors.New("trailing bytes after transaction")
	}
	if n != int(m.Header.RequiredSignatures) {
		return nil, fmt.Errorf("transaction has %d signatures, message requires %d", n, m.Header.RequiredSignatures)
	}
	return &Transaction{Signatures: sigs, Message: m}, nil
}

func verify(key PublicKey, payload, sig []byte) error {
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(key[:], payload, sig) {
		return errors.New("invalid Ed25519 signature")
	}
	return nil
}

// appendLen appends a compact-u16 length.
func appendLen(b []byte, n int) []byte {
	for {
		c := byte(n & 0x7f)
		n >>= 7
		if n == 0 {
			return append(b, c)
		}
		b = append(b, c|0x80)
	}
}

type reader struct{ b []byte }

func (r *reader) take(n int) ([]byte, error) {
	if n > len(r.b) {
		return nil, errors.New("unexpected end of data")
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, nil
}

func (r *reader) byte() (byte, error) {
	v, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return v[0], nil
}

// length decodes a compact-u16, rejecting overlong and non-minimal encodings
// as the runtime does.
func (r *reader) length() (int, error) {
	var n int
	for i := range 3 {
		c, err := r.byte()
		if err != nil {
			return 0, err
		}
		n |= int(c&0x7f) << (7 * i)
		if c&0x80 == 0 {
			if i > 0 && c == 0 {
				return 0, errors.New("non-minimal compact-u16")
			}
			if n > 0xffff {
				return 0, errors.New("compact-u16 overflow")
			}
			return n, nil
		}
	}
	return 0, errors.New("compact-u16 too long")
}

func (r *reader) bytes() ([]byte, error) {
	n, err := r.length()
	if err != nil {
		return nil, err
	}
	v, err := r.take(n)
	return slices.Clone(v), err
}

func (r *reader) key() (k PublicKey, err error) {
	v, err := r.take(32)
	copy(k[:], v)
	return k, err
}

func (r *reader) message() (*Message, error) {
	m := &Message{}
	first, err := r.byte()
	if err != nil {
		return nil, err
	}
	if first&0x80 != 0 {
		if first != 0x80 {
			return nil, fmt.Errorf("unsupported message version %d", first&0x7f)
		}
		m.Version = V0
		if first, err = r.byte(); err != nil {
			return nil, err
		}
	}
	m.Header.RequiredSignatures = first
	if m.Header.ReadonlySigned, err = r.byte(); err != nil {
		return nil, err
	}
	if m.Header.ReadonlyUnsigned, err = r.byte(); err != nil {
		return nil, err
	}
	n, err := r.length()
	if err != nil {
		return nil, err
	}
	for range n {
		k, err := r.key()
		if err != nil {
			return nil, err
		}
		m.AccountKeys = append(m.AccountKeys, k)
	}
	bh, err := r.take(32)
	if err != nil {
		return nil, err
	}
	copy(m.RecentBlockhash[:], bh)
	if n, err = r.length(); err != nil {
		return nil, err
	}
	for range n {
		var ix CompiledInstruction
		if ix.ProgramIndex, err = r.byte(); err != nil {
			return nil, err
		}
		if ix.Accounts, err = r.bytes(); err != nil {
			return nil, err
		}
		if ix.Data, err = r.bytes(); err != nil {
			return nil, err
		}
		m.Instructions = append(m.Instructions, ix)
	}
	if m.Version == V0 {
		if n, err = r.length(); err != nil {
			return nil, err
		}
		for range n {
			var l Lookup
			if l.Table, err = r.key(); err != nil {
				return nil, err
			}
			if l.Writable, err = r.bytes(); err != nil {
				return nil, err
			}
			if l.Readonly, err = r.bytes(); err != nil {
				return nil, err
			}
			m.Lookups = append(m.Lookups, l)
		}
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var radix = big.NewInt(58)

func encodeBase58(b []byte) string {
	n := new(big.Int).SetBytes(b)
	var out []byte
	mod := new(big.Int)
	for n.Sign() > 0 {
		n.DivMod(n, radix, mod)
		out = append(out, alphabet[mod.Int64()])
	}
	for _, c := range b {
		if c != 0 {
			break
		}
		out = append(out, '1')
	}
	slices.Reverse(out)
	return string(out)
}

func decodeBase58(s string) ([]byte, error) {
	if s == "" || len(s) > 128 {
		return nil, errors.New("bad base58 length")
	}
	n := new(big.Int)
	zeros := 0
	for i := 0; i < len(s); i++ {
		d := bytes.IndexByte([]byte(alphabet), s[i])
		if d < 0 {
			return nil, fmt.Errorf("bad base58 character %q", s[i])
		}
		if d == 0 && n.Sign() == 0 {
			zeros++
		}
		n.Mul(n, radix)
		n.Add(n, big.NewInt(int64(d)))
	}
	return append(make([]byte, zeros), n.Bytes()...), nil
}
