// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

// Package delivery is the client of a service GitHub sends webhooks to (a
// system link, miniprow) that has each delivery verified by the exchange
// (deadropx), which alone holds the secret the service's GitHub App signs
// deliveries with, and takes from it the repository's token the delivery
// is worth.
//
// GitHub signs a delivery with an HMAC: whoever can verify one can forge
// one. So the service does not hold the secret. It forwards each delivery
// whole, the signature header and the body byte for byte, and presents
// its own service identity as the actor:
//
//   - a delivery about a repository is exchanged (RFC 8693, subject token
//     type SubjectTokenType) for a token of that repository's, for the
//     audience and the scopes the service works with. The exchange is the
//     verification. The request names no repository: the exchange reads it
//     from the signed bytes, and which App's delivery it is from the secret
//     it verifies under;
//   - a delivery about no repository (an installation's, an
//     organization's), or one the service has no use of a token for, is
//     worth no token, and is verified alone (VerifyPath);
//   - a delivery can be exchanged again, later, for another token it is
//     worth (Exchange): an identity to sign with, for what the delivery
//     started. The service keeps the delivery, not a credential, and the
//     exchange verifies it each time.
//
// What a service may ask for is the exchange's to say: its exchanger pins
// the App, the actor, the audience and the scopes. Nothing here parses or
// logs the token it gets: it is opaque. (platform docs/evaluation
// "Standing", docs/miniprow.)
package delivery

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/carabiner-dev/deadrop/pkg/client/exchange"
)

const (
	// SubjectTokenType is the RFC 8693 type of a delivery GitHub signed.
	SubjectTokenType = "urn:carabiner:params:oauth:token-type:github-webhook" //nolint:gosec // a token type, not a credential
	// VerifyPath is where the exchange verifies a delivery without
	// exchanging it.
	VerifyPath = "/webhooks/github/verify"
	// MaxBody is the largest body the exchange takes: a delivery over it
	// cannot be verified. GitHub caps its payloads at 25 MB and sends few
	// events anywhere near this.
	MaxBody = 5 << 20

	signaturePrefix = "sha256="
	maxAnswer       = 64 << 10
)

// Identity is the service's own identity: a source of the identity token
// it presents to the exchange as the actor (a GCP identity token audienced
// "deadrop").
type Identity interface {
	GetJWT(ctx context.Context) (string, error)
}

// IdentityFunc is a function that is an Identity.
type IdentityFunc func(ctx context.Context) (string, error)

// GetJWT calls the function.
func (f IdentityFunc) GetJWT(ctx context.Context) (string, error) { return f(ctx) }

var (
	// ErrInvalid reports a delivery that is not one GitHub signed: the
	// exchange looked at it and refused it. The request is to be rejected.
	ErrInvalid = errors.New("the delivery is not one GitHub signed")
	// ErrNotOnboarded reports a delivery that is GitHub's, about a
	// repository that gets no token: it is not connected, its namespace is
	// unclaimed or suspended, or what the service asks for is not on for
	// it. The normal case for a repository carabiner does not work with;
	// the delivery is still to be handled.
	ErrNotOnboarded = errors.New("the repository is not onboarded in carabiner")
	// ErrRefused reports, of a delivery that got no token, that the
	// platform knows the repository and denied it this token: its
	// namespace is suspended, or what the token is of is turned off (the
	// account to sign as is disabled). Such an error is ErrNotOnboarded as
	// well, since the delivery is GitHub's and has no token either way;
	// one that is ErrNotOnboarded alone is of a repository the platform
	// does not work with at all. The difference is for a caller that does
	// something else for a repository that is not the platform's, and
	// must not do it for one that was told no.
	ErrRefused = errors.New("the platform refused the repository this token")
)

// Verdict is what a verified delivery is worth.
type Verdict struct {
	// RepositoryToken is the repository's token, for the audience and the
	// scopes the Verifier asks for, "" when the delivery was not exchanged
	// or is about a repository that gets none. Opaque: never parsed, never
	// logged.
	RepositoryToken string
	// App names the GitHub App the delivery was sent to, and
	// InstallationID and RepositoryID are GitHub's ids, as the exchange
	// read them from the signed bytes: reported when the delivery was
	// verified alone.
	App            string
	InstallationID string
	RepositoryID   string
	// ExchangeErr is why a delivery that was to be exchanged has no token
	// though the exchange never refused the repository one: it gave no
	// answer (no exchanger took the request, the tenant lookup was down)
	// and the delivery was verified alone. Nil when the delivery was
	// exchanged, was not to be, or is of a repository that gets no token.
	// The delivery is GitHub's either way; what its token was for may
	// want to fail rather than go on as if the repository had none.
	ExchangeErr error
}

// Verifier has deliveries verified and exchanged.
type Verifier struct {
	identity    Identity         // the service's identity (GCP identity token, audience "deadrop")
	exchanger   *exchange.Client // the exchange's token endpoint
	exchangeURL string           // the exchange's URL, for the verify endpoint
	audience    string           // the audience the repository token is for
	scopes      []string         // the scopes it is asked with
	httpClient  *http.Client
}

// New creates a Verifier that presents identity tokens from identity as
// the actor at the exchange at exchangeURL, and asks for repository tokens
// audienced to audience with the given scopes: what the service's
// exchanger of deliveries allows, exactly, since a request for anything
// else selects none.
func New(identity Identity, exchangeURL, audience string, scopes ...string) *Verifier {
	exchangeURL = strings.TrimSuffix(exchangeURL, "/")
	return &Verifier{
		identity:    identity,
		exchanger:   exchange.NewClient(exchangeURL),
		exchangeURL: exchangeURL,
		audience:    audience,
		scopes:      append([]string(nil), scopes...),
		httpClient:  &http.Client{Timeout: 30 * time.Second},
	}
}

// Subject renders a delivery as the exchange takes it: the value of the
// X-Hub-Signature-256 header, a dot, and the body in unpadded base64url.
// The body is what GitHub sent, byte for byte: the signature is over it.
func Subject(signature string, body []byte) (string, error) {
	signature = strings.TrimSpace(signature)
	if !strings.HasPrefix(signature, signaturePrefix) || len(signature) != len(signaturePrefix)+64 {
		return "", fmt.Errorf("%w: no sha256 signature", ErrInvalid)
	}
	if len(body) == 0 {
		return "", fmt.Errorf("%w: no body", ErrInvalid)
	}
	if len(body) > MaxBody {
		return "", fmt.Errorf("%w: a body of %d bytes is over the %d the exchange verifies", ErrInvalid, len(body), MaxBody)
	}
	return signature + "." + base64.RawURLEncoding.EncodeToString(body), nil
}

// Take has a delivery verified and returns what it is worth. forRepository
// says whether to exchange it for the repository's token: the caller has a
// use for one, and the body names a repository and an installation, as the
// caller read them from the still unverified bytes. It only picks the
// question asked, and either answer comes from the exchange's reading of
// the signed bytes.
//
// It returns ErrInvalid when the delivery is not GitHub's. A delivery that
// is GitHub's always gets a Verdict, with no token when the repository
// gets none, or when the exchange could not say (Verdict.ExchangeErr
// tells the two apart). Any other error means the exchange gave no answer
// on the delivery itself, which is neither to be trusted nor rejected as
// forged.
func (v *Verifier) Take(ctx context.Context, signature string, body []byte, forRepository bool) (*Verdict, error) {
	subject, err := Subject(signature, body)
	if err != nil {
		return nil, err
	}
	actor, err := v.identity.GetJWT(ctx)
	if err != nil {
		return nil, fmt.Errorf("getting identity token: %w", err)
	}
	if !forRepository {
		return v.verify(ctx, subject, actor)
	}
	token, err := v.exchange(ctx, subject, actor, v.audience, v.scopes)
	switch {
	case err == nil:
		return &Verdict{RepositoryToken: token}, nil
	case errors.Is(err, ErrInvalid):
		return nil, err
	case errors.Is(err, ErrNotOnboarded):
		// The exchange verifies before it asks who the repository is, so
		// the delivery is GitHub's.
		return &Verdict{}, nil
	}
	// The exchange did not say whether the delivery is GitHub's (no
	// exchanger took it, the tenant lookup was down). Ask that alone: the
	// delivery is handled without a token rather than dropped.
	verdict, verr := v.verify(ctx, subject, actor)
	if verr != nil {
		return nil, fmt.Errorf("%w (and exchanging it: %w)", verr, err)
	}
	verdict.ExchangeErr = err
	return verdict, nil
}

// Exchange exchanges a delivery, as Subject renders it, for another token
// it is worth: one for audience, asked with scopes, which the service has
// an exchanger of deliveries for beside the one Take asks. It is how a
// service gets, when the work a delivery started comes to need it, a
// credential it does not ask for on every delivery: the identity it signs
// with (audience "sigstore", no scope). The delivery is verified again by
// the exchange, so it need not have gone through Take, and the token is
// whoever's the exchanger says the delivery speaks for.
//
// It returns ErrInvalid when the delivery is not GitHub's and
// ErrNotOnboarded when it is and gets no such token: the repository is not
// one the platform works with, or (the error is then ErrRefused too) the
// platform denied it, because what the token is of is turned off.
// Any other error means the exchange gave no answer. The token is opaque.
func (v *Verifier) Exchange(ctx context.Context, subject, audience string, scopes ...string) (string, error) {
	if subject == "" {
		return "", fmt.Errorf("%w: no delivery", ErrInvalid)
	}
	if audience == "" {
		return "", errors.New("no audience to exchange the delivery for")
	}
	actor, err := v.identity.GetJWT(ctx)
	if err != nil {
		return "", fmt.Errorf("getting identity token: %w", err)
	}
	return v.exchange(ctx, subject, actor, audience, scopes)
}

// exchange exchanges the delivery for a token of what it speaks for.
func (v *Verifier) exchange(ctx context.Context, subject, actor, audience string, scopes []string) (string, error) {
	resp, err := v.exchanger.ExchangeToken(ctx, &exchange.ExchangeRequest{
		SubjectToken:     subject,
		SubjectTokenType: SubjectTokenType,
		ActorToken:       actor,
		Audience:         []string{audience},
		Scope:            scopes,
	})
	if err != nil {
		return "", classify(err)
	}
	if resp.GetAccessToken() == "" {
		return "", errors.New("the exchange returned an empty token")
	}
	return resp.GetAccessToken(), nil
}

// classify reads the exchange's refusal. Its client folds the OAuth error
// into text, so the codes are the signal: invalid_token for a subject that
// did not verify, unless it is this service's own actor token that failed;
// invalid_target for a repository keystone knows nothing to answer for,
// and invalid_scope for one it knows and denies.
func classify(err error) error {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "invalid_scope"):
		return fmt.Errorf("%w: %w: %s", ErrNotOnboarded, ErrRefused, msg)
	case strings.Contains(msg, "invalid_target"):
		return fmt.Errorf("%w: %s", ErrNotOnboarded, msg)
	case strings.Contains(msg, "invalid_token") && !strings.Contains(msg, "actor token"):
		return fmt.Errorf("%w: %s", ErrInvalid, msg)
	}
	return fmt.Errorf("exchanging the delivery: %w", err)
}

// verify asks the exchange whether the delivery is GitHub's.
func (v *Verifier) verify(ctx context.Context, subject, actor string) (*Verdict, error) {
	form := url.Values{"delivery": {subject}, "actor_token": {actor}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.exchangeURL+VerifyPath, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("building the verification request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("having the delivery verified: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // nothing to do about it
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return nil, fmt.Errorf("reading the verification: %w", err)
	}
	var answer struct {
		Verified       bool   `json:"verified"`
		App            string `json:"app"`
		InstallationID string `json:"installation_id"`
		RepositoryID   string `json:"repository_id"`
		Error          string `json:"error"`
	}
	_ = json.Unmarshal(raw, &answer) //nolint:errcheck // an unreadable answer is no verification, below
	switch {
	case resp.StatusCode == http.StatusOK && answer.Verified:
		return &Verdict{App: answer.App, InstallationID: answer.InstallationID, RepositoryID: answer.RepositoryID}, nil
	case resp.StatusCode == http.StatusBadRequest && answer.Error == "invalid_token":
		return nil, ErrInvalid
	}
	return nil, fmt.Errorf("the exchange did not verify the delivery (HTTP %d %s)", resp.StatusCode, answer.Error)
}
