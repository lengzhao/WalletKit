package passkey

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"time"

	walletkit "github.com/lengzhao/WalletKit"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Secure Payment Confirmation (SPC, https://www.w3.org/TR/secure-payment-confirmation/)
// makes the browser, not the page, show the payee, the total and the payment
// instrument in a native dialog before the passkey signs. The browser writes
// what it showed into clientDataJSON ("payment.get" with a "payment" member),
// so the assertion proves both the approval and the displayed values.
//
// WalletKit binds the display into the challenge (with the signing payload,
// nonce and expiry) and, on finish, requires the client data to repeat the
// display byte for byte. An ordinary WebAuthn assertion ("webauthn.get") can
// never complete an SPC ceremony, and an SPC assertion can never complete an
// ordinary one.

const kindSPC = "authorize-spc"

// PaymentDisplay is what the browser's SPC dialog shows. Every field is
// covered by the challenge and compared with the client data on finish.
//
// Only these fields reach the native dialog; anything else in the transaction
// (chain, nonce, signing domain) is bound by the signature but not shown, so
// adapters that need it shown must put it into InstrumentName.
type PaymentDisplay struct {
	// PayeeName is the recipient as shown. Use the full address; never a
	// nickname the wallet has not verified.
	PayeeName string `json:"payeeName"`
	// PayeeOrigin optionally shows a web origin (https://…) for the payee.
	PayeeOrigin string `json:"payeeOrigin,omitempty"`
	// Currency is a 3-letter upper-case code. Payment Request accepts any
	// well-formed code; do not use an ISO 4217 fiat code for a chain asset.
	Currency string `json:"currency"`
	// Value is a decimal string in Currency units (no exponent, no sign).
	Value string `json:"value"`
	// InstrumentName and InstrumentIcon describe the payment instrument; the
	// icon must be an absolute URL the browser can fetch.
	InstrumentName string `json:"instrumentName"`
	InstrumentIcon string `json:"instrumentIcon"`
}

var (
	currencyRE = regexp.MustCompile(`^[A-Z]{3}$`)
	valueRE    = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
)

func (d *PaymentDisplay) validate() error {
	if d == nil {
		return errors.New("passkey: secure payment confirmation needs a payment display")
	}
	if d.PayeeName == "" && d.PayeeOrigin == "" {
		return errors.New("passkey: payment display needs a payee")
	}
	if d.PayeeOrigin != "" {
		if u, err := url.Parse(d.PayeeOrigin); err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
			return fmt.Errorf("passkey: payee origin %q must be an https origin", d.PayeeOrigin)
		}
	}
	if !currencyRE.MatchString(d.Currency) {
		return fmt.Errorf("passkey: currency %q must be 3 upper-case letters", d.Currency)
	}
	if !valueRE.MatchString(d.Value) {
		return fmt.Errorf("passkey: value %q must be a non-negative decimal", d.Value)
	}
	if d.InstrumentName == "" {
		return errors.New("passkey: payment display needs an instrument name")
	}
	if u, err := url.Parse(d.InstrumentIcon); err != nil || !u.IsAbs() {
		return fmt.Errorf("passkey: instrument icon %q must be an absolute URL", d.InstrumentIcon)
	}
	return nil
}

// fields returns the display for the challenge hash, in a fixed order.
func (d *PaymentDisplay) fields() [][]byte {
	return [][]byte{[]byte("spc/v1"), []byte(d.PayeeName), []byte(d.PayeeOrigin), []byte(d.Currency), []byte(d.Value),
		[]byte(d.InstrumentName), []byte(d.InstrumentIcon)}
}

// PaymentRequest is the data member of a "secure-payment-confirmation"
// PaymentMethodData plus the PaymentDetails total, in the JSON shape the page
// passes to new PaymentRequest (binary fields base64url). The page must not
// change it: whatever the browser shows comes back in the client data and is
// compared with the intent.
type PaymentRequest struct {
	CredentialIDs []string          `json:"credentialIds"`
	Challenge     string            `json:"challenge"`
	RPID          string            `json:"rpId"`
	PayeeName     string            `json:"payeeName,omitempty"`
	PayeeOrigin   string            `json:"payeeOrigin,omitempty"`
	Instrument    PaymentInstrument `json:"instrument"`
	Timeout       int64             `json:"timeout"` // milliseconds
	Total         PaymentAmount     `json:"total"`
}

type PaymentInstrument struct {
	DisplayName     string `json:"displayName"`
	Icon            string `json:"icon"`
	IconMustBeShown bool   `json:"iconMustBeShown"`
}

type PaymentAmount struct {
	Currency string `json:"currency"`
	Value    string `json:"value"`
}

// BeginPaymentRegistration is BeginRegistration for a passkey intended for
// SPC: it requests the WebAuthn "payment" extension (isPayment) and a
// discoverable, user-verifying platform credential, which is what browsers
// that implement SPC require. Approval rules are those of BeginRegistration.
func (s *Service) BeginPaymentRegistration(ctx context.Context, userID []byte, approval *Authorization) (string, *protocol.CredentialCreation, error) {
	return s.beginRegistration(ctx, userID, approval,
		webauthn.WithExtensions(webauthn.WithExtension("payment", map[string]any{"isPayment": true})),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			AuthenticatorAttachment: protocol.Platform,
			RequireResidentKey:      protocol.ResidentKeyRequired(),
			ResidentKey:             protocol.ResidentKeyRequirementRequired,
			UserVerification:        protocol.VerificationRequired,
		}))
}

// BeginPaymentConfirmation starts an SPC ceremony for intent, whose Payment
// must be set. The returned request goes to the browser unchanged; finish it
// with FinishAuthorization. Only an SPC assertion ("payment.get") whose
// client data repeats intent.Payment completes it: there is no fallback to an
// ordinary WebAuthn assertion, so requiring SPC cannot be silently downgraded.
func (s *Service) BeginPaymentConfirmation(ctx context.Context, user *User, intent Intent) (string, *PaymentRequest, error) {
	if err := intent.validate(); err != nil {
		return "", nil, err
	}
	if err := intent.Payment.validate(); err != nil {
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
	_, session, err := s.wa.BeginLogin(user, webauthn.WithChallenge(challenge))
	if err != nil {
		return "", nil, fmt.Errorf("passkey: begin payment confirmation: %w", err)
	}
	id, err := s.put(ctx, Pending{Kind: kindSPC, UserID: user.ID, Session: *session, Nonce: nonce, Expires: expires})
	if err != nil {
		return "", nil, err
	}
	d := intent.Payment
	req := &PaymentRequest{
		Challenge:   base64.RawURLEncoding.EncodeToString(challenge),
		RPID:        s.wa.Config.RPID,
		PayeeName:   d.PayeeName,
		PayeeOrigin: d.PayeeOrigin,
		Instrument:  PaymentInstrument{DisplayName: d.InstrumentName, Icon: d.InstrumentIcon, IconMustBeShown: true},
		Timeout:     s.ttl.Milliseconds(),
		Total:       PaymentAmount{Currency: d.Currency, Value: d.Value},
	}
	for _, c := range user.Credentials {
		req.CredentialIDs = append(req.CredentialIDs, base64.RawURLEncoding.EncodeToString(c.ID))
	}
	return id, req, nil
}

// clientPayment is the "payment" member of SPC client data
// (CollectedClientAdditionalPaymentData).
type clientPayment struct {
	RPID        string        `json:"rpId"`
	TopOrigin   string        `json:"topOrigin"`
	PayeeName   string        `json:"payeeName"`
	PayeeOrigin string        `json:"payeeOrigin"`
	Total       PaymentAmount `json:"total"`
	Instrument  struct {
		DisplayName string `json:"displayName"`
		Icon        string `json:"icon"`
	} `json:"instrument"`
}

// checkPayment verifies the SPC-specific part of an assertion: the ceremony
// type and that the browser displayed exactly d. The WebAuthn checks
// (challenge, origin, RP ID hash, flags, signature, counter) follow in
// ValidateLogin, which verifies the signature over the raw client data.
func (s *Service) checkPayment(parsed *protocol.ParsedCredentialAssertionData, d *PaymentDisplay, origins []string) error {
	if parsed.Response.CollectedClientData.Type != "payment.get" {
		return fmt.Errorf("%w: secure payment confirmation required, got a %q assertion", walletkit.ErrUnauthorized, parsed.Response.CollectedClientData.Type)
	}
	var cd struct {
		Payment *clientPayment `json:"payment"`
	}
	if err := json.Unmarshal(parsed.Raw.AssertionResponse.ClientDataJSON, &cd); err != nil || cd.Payment == nil {
		return fmt.Errorf("%w: client data has no payment member", walletkit.ErrInvalidProof)
	}
	p := cd.Payment
	switch {
	case p.RPID != s.wa.Config.RPID:
		return fmt.Errorf("%w: payment rpId %q", walletkit.ErrUnauthorized, p.RPID)
	case !slices.Contains(origins, p.TopOrigin):
		return fmt.Errorf("%w: payment topOrigin %q not allowed", walletkit.ErrUnauthorized, p.TopOrigin)
	case p.PayeeName != d.PayeeName || p.PayeeOrigin != d.PayeeOrigin:
		return fmt.Errorf("%w: displayed payee %q differs from the transaction", walletkit.ErrUnauthorized, p.PayeeName)
	case p.Total.Currency != d.Currency || p.Total.Value != d.Value:
		return fmt.Errorf("%w: displayed total %s %s differs from the transaction", walletkit.ErrUnauthorized, p.Total.Value, p.Total.Currency)
	case p.Instrument.DisplayName != d.InstrumentName || p.Instrument.Icon != d.InstrumentIcon:
		return fmt.Errorf("%w: displayed instrument %q differs from the transaction", walletkit.ErrUnauthorized, p.Instrument.DisplayName)
	}
	// The signature covers the raw client data, so relabelling the parsed
	// copy for go-webauthn's "webauthn.get" check does not weaken it.
	parsed.Response.CollectedClientData.Type = protocol.AssertCeremony
	// Browsers return a "payment" client extension output (carrying the
	// optional browser-bound signature) without it being requested. Client
	// outputs are not covered by the passkey signature and WalletKit does not
	// use browser-bound keys, so drop it instead of failing go-webauthn's
	// unsolicited-output check.
	delete(parsed.ClientExtensionResults.Extra, "payment")
	return nil
}
