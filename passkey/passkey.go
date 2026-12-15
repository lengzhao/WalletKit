// Package passkey authorizes exact signing payloads with WebAuthn passkeys.
//
// A passkey cannot produce chain signatures: authenticators sign
// authenticatorData||SHA-256(clientDataJSON) with P-256 or Ed25519 keys that no
// mainstream chain accepts as an account key. The passkey therefore authorizes
// and a separate chain signer produces the final signature:
//
//  1. The adapter builds canonical signing bytes for the transaction.
//  2. [Service.BeginAuthorization] binds those bytes, the chain, the account and
//     the display summary into a single-use challenge.
//  3. The user approves on the authenticator; the browser returns an assertion.
//  4. [Service.FinishAuthorization] recomputes the challenge from the payload the
//     server is about to sign, verifies origin, RP ID, user verification,
//     signature and counter, and consumes the challenge.
//  5. [Guard] lets the chain signer sign only those exact bytes, once.
//
// Any change to the transaction, a second use of the same assertion, an expired
// challenge, a revoked credential or an assertion from another origin fails
// with [walletkit.ErrUnauthorized].
package passkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	walletkit "github.com/lengzhao/WalletKit"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

const challengeDomain = "walletkit/passkey/authorize/v1"

// ManagementChain marks intents that change the account's own credentials.
const ManagementChain = "walletkit:credentials"

// Intent is what the user approves. Payload must be the adapter's canonical
// signing bytes; Summary is the text the application showed the user.
type Intent struct {
	ChainID string
	Account string
	Payload []byte
	Summary string
	// Payment is what a Secure Payment Confirmation dialog shows. It is
	// required by BeginPaymentConfirmation and, when set, bound into the
	// challenge of either ceremony.
	Payment *PaymentDisplay
}

// Authorization proves that a user approved one Intent with one credential.
// Only FinishAuthorization creates valid values: a literal, a value whose
// fields were changed, or one whose approval window (the ceremony TTL) has
// passed is rejected. It can be used once, by Guard or by a management call.
// The single use is recorded in the Store (the grant is a pending record that
// TakePending removes atomically), so copies, different Guards, concurrent
// callers and other processes sharing the Store all see the same use.
type Authorization struct {
	UserID       []byte
	CredentialID []byte
	ChainID      string
	Account      string
	PayloadHash  [32]byte
	// SPC reports that the approval came from a Secure Payment Confirmation
	// dialog whose displayed payee, total and instrument matched the intent.
	SPC        bool
	ApprovedAt time.Time

	grant *grant
}

type grant struct {
	svc    *Service
	id     string   // pending record holding the single use and expiry
	sealed [32]byte // digest of the exported fields at issue time
}

const kindGrant = "grant"

func (a *Authorization) digest() [32]byte {
	h := sha256.New()
	spc := []byte{0}
	if a.SPC {
		spc[0] = 1
	}
	for _, f := range [][]byte{a.UserID, a.CredentialID, []byte(a.ChainID), []byte(a.Account), a.PayloadHash[:], spc} {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(f))))
		h.Write(f)
	}
	return [32]byte(h.Sum(nil))
}

// use consumes the authorization. Local checks run first so that a modified
// copy does not burn the original; the store then decides the single use.
func (a *Authorization) use(ctx context.Context) error {
	if a == nil || a.grant == nil || a.grant.svc == nil || a.digest() != a.grant.sealed {
		return fmt.Errorf("%w: authorization missing, modified or not issued by FinishAuthorization", walletkit.ErrUnauthorized)
	}
	p, err := a.grant.svc.take(ctx, a.grant.id, kindGrant)
	if err != nil {
		return fmt.Errorf("authorization already used or expired: %w", err)
	}
	if !bytes.Equal(p.UserID, a.UserID) || !bytes.Equal(p.Nonce, a.grant.sealed[:]) {
		return fmt.Errorf("%w: authorization does not match its grant", walletkit.ErrUnauthorized)
	}
	return nil
}

// User is an account holder. Credentials must contain only active passkeys.
type User struct {
	ID          []byte
	Name        string
	DisplayName string
	Credentials []webauthn.Credential
}

func (u *User) WebAuthnID() []byte                         { return u.ID }
func (u *User) WebAuthnName() string                       { return u.Name }
func (u *User) WebAuthnDisplayName() string                { return u.DisplayName }
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// Pending is a server-side ceremony record. It never leaves the server.
type Pending struct {
	Kind   string // "register", "authorize" or "grant"
	UserID []byte
	// Approver is the credential that approved a registration; nil for a
	// first enrollment.
	Approver []byte
	Session  webauthn.SessionData
	Nonce    []byte
	Expires  time.Time
}

// ErrConflict is returned by Store.AddCredential when the account's
// credentials no longer satisfy the registration's precondition.
var ErrConflict = errors.New("passkey: credential state changed")

// Store persists users, credentials, pending ceremonies and authorization
// grants. TakePending must delete the record atomically so that a ceremony or
// an authorization completes at most once. Implementations must return only
// non-revoked credentials from User.
type Store interface {
	User(ctx context.Context, userID []byte) (*User, error)
	// AddCredential adds c atomically with a precondition checked in the same
	// transaction: with approver nil the user must have no active credential
	// (first enrollment); otherwise approver must still be active. A failed
	// precondition returns an error wrapping ErrConflict.
	AddCredential(ctx context.Context, userID []byte, c webauthn.Credential, approver []byte) error
	// UpdateCredential stores the new sign counter and flags. It must not
	// lower a stored non-zero counter (concurrent ceremonies may finish out
	// of order).
	UpdateCredential(ctx context.Context, userID []byte, c webauthn.Credential) error
	RevokeCredential(ctx context.Context, userID, credentialID []byte) error
	PutPending(ctx context.Context, id string, p Pending) error
	TakePending(ctx context.Context, id string) (Pending, error)
}

// Config configures the relying party.
type Config struct {
	RPID          string   // e.g. "wallet.example.com"
	RPDisplayName string   // shown by the authenticator
	RPOrigins     []string // e.g. "https://wallet.example.com"
	// TTL bounds how long a ceremony may stay open. Defaults to 2 minutes.
	TTL time.Duration
	// Now is used for tests. Defaults to time.Now.
	Now func() time.Time
}

// Service runs registration and transaction authorization ceremonies.
type Service struct {
	wa    *webauthn.WebAuthn
	store Store
	ttl   time.Duration
	now   func() time.Time
}

func New(cfg Config, store Store) (*Service, error) {
	if store == nil {
		return nil, errors.New("passkey: nil store")
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 2 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPDisplayName,
		RPOrigins:     cfg.RPOrigins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("passkey: %w", err)
	}
	return &Service{wa: wa, store: store, ttl: cfg.TTL, now: cfg.Now}, nil
}

// BeginRegistration starts adding a passkey to the stored user. When the user
// has active passkeys, approval must come from FinishAuthorization for
// RegistrationIntent(userID), signed by one of them, within its TTL; it is
// consumed. With no active passkey approval is ignored and the caller must
// already have authenticated the user (first enrollment or recovery).
func (s *Service) BeginRegistration(ctx context.Context, userID []byte, approval *Authorization) (string, *protocol.CredentialCreation, error) {
	return s.beginRegistration(ctx, userID, approval)
}

func (s *Service) beginRegistration(ctx context.Context, userID []byte, approval *Authorization, opts ...webauthn.RegistrationOption) (string, *protocol.CredentialCreation, error) {
	user, err := s.store.User(ctx, userID)
	if err != nil {
		return "", nil, fmt.Errorf("passkey: load user: %w", err)
	}
	var approver []byte
	if len(user.Credentials) > 0 {
		if err := s.useManagement(ctx, user, RegistrationIntent(user.ID), approval); err != nil {
			return "", nil, fmt.Errorf("adding a passkey requires approval from an existing passkey: %w", err)
		}
		approver = bytes.Clone(approval.CredentialID)
	}
	exclude := make([]protocol.CredentialDescriptor, len(user.Credentials))
	for i, c := range user.Credentials {
		exclude[i] = c.Descriptor()
	}
	creation, session, err := s.wa.BeginRegistration(user, append([]webauthn.RegistrationOption{webauthn.WithExclusions(exclude)}, opts...)...)
	if err != nil {
		return "", nil, fmt.Errorf("passkey: begin registration: %w", err)
	}
	id, err := s.put(ctx, Pending{Kind: "register", UserID: user.ID, Approver: approver, Session: *session})
	if err != nil {
		return "", nil, err
	}
	return id, creation, nil
}

// FinishRegistration verifies the attestation response and stores the passkey.
func (s *Service) FinishRegistration(ctx context.Context, ceremonyID string, response []byte) (*webauthn.Credential, error) {
	p, err := s.take(ctx, ceremonyID, "register")
	if err != nil {
		return nil, err
	}
	user, err := s.store.User(ctx, p.UserID)
	if err != nil {
		return nil, fmt.Errorf("passkey: load user: %w", err)
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err)
	}
	cred, err := s.wa.CreateCredential(user, p.Session, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err)
	}
	if !cred.Flags.UserVerified {
		return nil, fmt.Errorf("%w: user verification required", walletkit.ErrUnauthorized)
	}
	// The store re-checks the precondition atomically: a first enrollment
	// fails if another passkey was enrolled meanwhile (concurrent first
	// registrations: exactly one wins), an approved one fails if the approver
	// was revoked meanwhile.
	if err := s.store.AddCredential(ctx, user.ID, *cred, p.Approver); err != nil {
		if errors.Is(err, ErrConflict) {
			return nil, fmt.Errorf("%w: %w", walletkit.ErrUnauthorized, err)
		}
		return nil, fmt.Errorf("passkey: store credential: %w", err)
	}
	return cred, nil
}

// RegistrationIntent is the management intent an existing passkey approves
// before another passkey can be added to the account.
func RegistrationIntent(userID []byte) Intent {
	return Intent{
		ChainID: ManagementChain,
		Account: base64.RawURLEncoding.EncodeToString(userID),
		Payload: append([]byte("walletkit/passkey/add-credential/v1:"), userID...),
		Summary: "Add a passkey to this account",
	}
}

// RevokeIntent is the management intent an active passkey approves before
// credentialID is revoked.
func RevokeIntent(userID, credentialID []byte) Intent {
	return Intent{
		ChainID: ManagementChain,
		Account: base64.RawURLEncoding.EncodeToString(userID),
		Payload: revokePayload(userID, credentialID),
		Summary: "Remove passkey " + base64.RawURLEncoding.EncodeToString(credentialID) + " from this account",
	}
}

func revokePayload(userID, credentialID []byte) []byte {
	b := []byte("walletkit/passkey/revoke-credential/v1:")
	b = binary.BigEndian.AppendUint32(b, uint32(len(userID)))
	b = append(b, userID...)
	return append(b, credentialID...)
}

// useManagement checks that approval authorizes want for user, was signed by
// one of user's active passkeys, and consumes it.
func (s *Service) useManagement(ctx context.Context, user *User, want Intent, approval *Authorization) error {
	if approval == nil || !bytes.Equal(approval.UserID, user.ID) || approval.ChainID != want.ChainID ||
		approval.Account != want.Account || approval.PayloadHash != sha256.Sum256(want.Payload) {
		return fmt.Errorf("%w: approval does not match the requested change", walletkit.ErrUnauthorized)
	}
	active := false
	for _, c := range user.Credentials {
		active = active || bytes.Equal(c.ID, approval.CredentialID)
	}
	if !active {
		return fmt.Errorf("%w: approving passkey is no longer active", walletkit.ErrUnauthorized)
	}
	if approval.grant == nil || approval.grant.svc != s {
		return fmt.Errorf("%w: approval was not issued by this service", walletkit.ErrUnauthorized)
	}
	return approval.use(ctx)
}

// BeginAuthorization returns WebAuthn request options whose challenge is bound
// to intent. Send the options to the browser and keep the ceremony ID.
func (s *Service) BeginAuthorization(ctx context.Context, user *User, intent Intent) (string, *protocol.CredentialAssertion, error) {
	if err := intent.validate(); err != nil {
		return "", nil, err
	}
	if len(user.Credentials) == 0 {
		return "", nil, fmt.Errorf("%w: no active passkey", walletkit.ErrUnauthorized)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", nil, err
	}
	expires := s.now().Add(s.ttl).Truncate(time.Second)
	challenge := bindChallenge(s.wa.Config.RPID, user.ID, intent, nonce, expires)
	assertion, session, err := s.wa.BeginLogin(user, webauthn.WithChallenge(challenge))
	if err != nil {
		return "", nil, fmt.Errorf("passkey: begin authorization: %w", err)
	}
	id, err := s.put(ctx, Pending{Kind: "authorize", UserID: user.ID, Session: *session, Nonce: nonce, Expires: expires})
	if err != nil {
		return "", nil, err
	}
	return id, assertion, nil
}

// FinishAuthorization verifies the assertion against the intent the server is
// about to sign. The ceremony is consumed even when verification fails. For a
// ceremony started with BeginPaymentConfirmation only an SPC assertion whose
// client data repeats intent.Payment is accepted; for one started with
// BeginAuthorization only an ordinary WebAuthn assertion is.
func (s *Service) FinishAuthorization(ctx context.Context, ceremonyID string, intent Intent, response []byte) (*Authorization, error) {
	if err := intent.validate(); err != nil {
		return nil, err
	}
	p, err := s.take(ctx, ceremonyID, "authorize", kindSPC)
	if err != nil {
		return nil, err
	}
	user, err := s.store.User(ctx, p.UserID)
	if err != nil {
		return nil, fmt.Errorf("passkey: load user: %w", err)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", walletkit.ErrInvalidProof, err)
	}
	spc := p.Kind == kindSPC
	if spc {
		if err := intent.Payment.validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", walletkit.ErrUnauthorized, err)
		}
		if err := s.checkPayment(parsed, intent.Payment, s.wa.Config.RPOrigins); err != nil {
			return nil, err
		}
	}
	// Recompute rather than trust the stored challenge: a modified intent
	// produces a different challenge and the client data no longer matches.
	session := p.Session
	session.Challenge = base64.RawURLEncoding.EncodeToString(bindChallenge(s.wa.Config.RPID, user.ID, intent, p.Nonce, p.Expires))
	cred, err := s.wa.ValidateLogin(user, session, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", walletkit.ErrUnauthorized, err)
	}
	if cred.Authenticator.CloneWarning {
		return nil, fmt.Errorf("%w: signature counter did not increase; possible cloned authenticator", walletkit.ErrUnauthorized)
	}
	if err := s.store.UpdateCredential(ctx, user.ID, *cred); err != nil {
		return nil, fmt.Errorf("passkey: update credential: %w", err)
	}
	auth := &Authorization{
		UserID:       bytes.Clone(user.ID),
		CredentialID: bytes.Clone(cred.ID),
		ChainID:      intent.ChainID,
		Account:      intent.Account,
		PayloadHash:  sha256.Sum256(intent.Payload),
		SPC:          spc,
		ApprovedAt:   s.now(),
	}
	sealed := auth.digest()
	id, err := s.put(ctx, Pending{Kind: kindGrant, UserID: auth.UserID, Nonce: sealed[:], Expires: s.now().Add(s.ttl)})
	if err != nil {
		return nil, err
	}
	auth.grant = &grant{svc: s, id: id, sealed: sealed}
	return auth, nil
}

// Revoke disables a passkey after an active passkey (possibly the same one)
// approved RevokeIntent(userID, credentialID). Pending ceremonies using the
// revoked passkey will fail.
func (s *Service) Revoke(ctx context.Context, userID, credentialID []byte, approval *Authorization) error {
	user, err := s.store.User(ctx, userID)
	if err != nil {
		return fmt.Errorf("passkey: load user: %w", err)
	}
	if err := s.useManagement(ctx, user, RevokeIntent(userID, credentialID), approval); err != nil {
		return err
	}
	return s.store.RevokeCredential(ctx, userID, credentialID)
}

// RecoveryRevoke disables a passkey without passkey approval. Revoking the
// last passkey reopens first enrollment, so call it only after verifying the
// user's identity out of band (the account recovery process), never from a
// route reachable with an ordinary session.
func (s *Service) RecoveryRevoke(ctx context.Context, userID, credentialID []byte) error {
	return s.store.RevokeCredential(ctx, userID, credentialID)
}

func (s *Service) put(ctx context.Context, p Pending) (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	if p.Expires.IsZero() {
		p.Expires = s.now().Add(s.ttl)
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	if err := s.store.PutPending(ctx, id, p); err != nil {
		return "", fmt.Errorf("passkey: store ceremony: %w", err)
	}
	return id, nil
}

func (s *Service) take(ctx context.Context, id string, kinds ...string) (Pending, error) {
	p, err := s.store.TakePending(ctx, id)
	if err != nil {
		return Pending{}, fmt.Errorf("%w: unknown or used ceremony: %w", walletkit.ErrUnauthorized, err)
	}
	if !slices.Contains(kinds, p.Kind) {
		return Pending{}, fmt.Errorf("%w: ceremony kind mismatch", walletkit.ErrUnauthorized)
	}
	if !s.now().Before(p.Expires) {
		return Pending{}, fmt.Errorf("%w: ceremony expired", walletkit.ErrUnauthorized)
	}
	return p, nil
}

func (i Intent) validate() error {
	if i.ChainID == "" || i.Account == "" || len(i.Payload) == 0 {
		return errors.New("passkey: intent requires chain, account and payload")
	}
	return nil
}

// bindChallenge hashes length-prefixed fields so no two distinct intents can
// share a challenge.
func bindChallenge(rpID string, userID []byte, i Intent, nonce []byte, expires time.Time) []byte {
	payload := sha256.Sum256(i.Payload)
	h := sha256.New()
	fields := [][]byte{[]byte(challengeDomain), []byte(rpID), userID, []byte(i.ChainID), []byte(i.Account), payload[:], []byte(i.Summary), nonce}
	if i.Payment != nil {
		fields = append(fields, i.Payment.fields()...)
	}
	for _, f := range fields {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		h.Write(n[:])
		h.Write(f)
	}
	var exp [8]byte
	binary.BigEndian.PutUint64(exp[:], uint64(expires.Unix()))
	h.Write(exp[:])
	return h.Sum(nil)
}

// ResponseBody reads a browser response with a size limit.
func ResponseBody(r *http.Request) ([]byte, error) {
	var b bytes.Buffer
	if _, err := b.ReadFrom(http.MaxBytesReader(nil, r.Body, 64<<10)); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
