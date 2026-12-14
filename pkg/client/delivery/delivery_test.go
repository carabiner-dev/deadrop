// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package delivery

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type identity string

func (i identity) GetJWT(context.Context) (string, error) {
	if i == "" {
		return "", errors.New("no identity")
	}
	return string(i), nil
}

// exchangeServer is the exchange as this package sees it: what it answers
// on each endpoint, and the forms it got.
type exchangeServer struct {
	token, verify func(url.Values) (int, string)
	tokenForms    []url.Values
	verifyForms   []url.Values
}

func (e *exchangeServer) start(t *testing.T) *Verifier {
	t.Helper()
	mux := http.NewServeMux()
	answer := func(forms *[]url.Values, fn *func(url.Values) (int, string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Errorf("parsing the form: %v", err)
			}
			*forms = append(*forms, r.PostForm)
			if *fn == nil {
				t.Errorf("unexpected call to %s", r.URL.Path)
				w.WriteHeader(http.StatusTeapot)
				return
			}
			status, body := (*fn)(r.PostForm)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			fmt.Fprint(w, body) //nolint:errcheck // test server
		}
	}
	mux.HandleFunc("/token", answer(&e.tokenForms, &e.token))
	mux.HandleFunc(VerifyPath, answer(&e.verifyForms, &e.verify))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return New(identity(theLink), srv.URL+"/", "https://argus.example/", linkScopes...)
}

func oauthError(status int, code, description string) func(url.Values) (int, string) {
	return func(url.Values) (int, string) {
		return status, fmt.Sprintf(`{"error":%q,"error_description":%q}`, code, description)
	}
}

func verified(url.Values) (status int, body string) {
	return http.StatusOK, `{"verified":true,"app":"syslink-github","installation_id":"77","repository_id":"","event_sha256":"feed"}`
}

const (
	readScope = "attestations:read"
	// theLink is the identity token the service presents as the actor.
	theLink = "the-link"
)

// linkScopes are what a system link asks a repository's token for.
var linkScopes = []string{readScope, "attestations:write", "policies:read"}

var (
	signature = "sha256=" + strings.Repeat("ab", 32)
	body      = []byte(`{"repository":{"id":4242},"installation":{"id":77}}`)
)

func TestSubject(t *testing.T) {
	got, err := Subject(" "+signature+"\n", body)
	if err != nil {
		t.Fatal(err)
	}
	if want := signature + "." + base64.RawURLEncoding.EncodeToString(body); got != want {
		t.Errorf("subject = %q, want %q", got, want)
	}
	for label, tc := range map[string]struct {
		signature string
		body      []byte
	}{
		"no signature":      {"", body},
		"a sha1 signature":  {"sha1=" + strings.Repeat("ab", 20), body},
		"a short signature": {"sha256=abcd", body},
		"no body":           {signature, nil},
		"a body too large":  {signature, make([]byte, MaxBody+1)},
	} {
		if _, err := Subject(tc.signature, tc.body); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", label, err)
		}
	}
}

// A delivery about a repository is exchanged: the request carries the
// delivery whole and this service as the actor, and names no repository.
func TestTakeExchangesARepositorysDelivery(t *testing.T) {
	ex := &exchangeServer{token: func(url.Values) (int, string) {
		return http.StatusOK, `{"access_token":"repo-token","token_type":"Bearer","expires_in":3600}`
	}}
	got, err := ex.start(t).Take(context.Background(), signature, body, true)
	if err != nil {
		t.Fatalf("Take: %v", err)
	}
	if got.RepositoryToken != "repo-token" || got.ExchangeErr != nil {
		t.Errorf("token = %q, exchange error %v", got.RepositoryToken, got.ExchangeErr)
	}
	if len(ex.tokenForms) != 1 || len(ex.verifyForms) != 0 {
		t.Fatalf("calls: %d exchanges, %d verifications; want one exchange", len(ex.tokenForms), len(ex.verifyForms))
	}
	form := ex.tokenForms[0]
	sent, _ := Subject(signature, body) //nolint:errcheck // checked in TestSubject
	for field, want := range map[string]string{
		"subject_token":      sent,
		"subject_token_type": SubjectTokenType,
		"actor_token":        theLink,
		"audience":           "https://argus.example/",
		"scope":              "attestations:read attestations:write policies:read",
	} {
		if form.Get(field) != want {
			t.Errorf("%s = %q, want %q", field, form.Get(field), want)
		}
	}
	if form.Has("resource") {
		t.Errorf("the request names a resource: %v", form["resource"])
	}
}

func TestTakeReadsTheExchangesRefusal(t *testing.T) {
	ctx := context.Background()

	// Not GitHub's: rejected, and nothing else is asked.
	ex := &exchangeServer{token: oauthError(http.StatusBadRequest, "invalid_token", "token validation failed: signature")}
	if _, err := ex.start(t).Take(ctx, signature, body, true); !errors.Is(err, ErrInvalid) {
		t.Errorf("a delivery that did not verify: %v, want ErrInvalid", err)
	}
	if len(ex.verifyForms) != 0 {
		t.Error("a refused delivery was sent to be verified again")
	}

	// GitHub's, of a repository that gets no token: handled without one.
	for _, code := range []string{"invalid_target", "invalid_scope"} {
		ex := &exchangeServer{token: oauthError(http.StatusBadRequest, code, "repository is not connected")}
		got, err := ex.start(t).Take(ctx, signature, body, true)
		if err != nil || got.RepositoryToken != "" || got.ExchangeErr != nil {
			t.Errorf("%s: %+v, %v; want a verdict with no token, and no failure of the exchange", code, got, err)
		}
		if len(ex.verifyForms) != 0 {
			t.Errorf("%s: verified again, though the exchange verifies before it refuses", code)
		}
	}

	// No word on the delivery itself: this service's own token failing,
	// no exchanger, the lookup down. The delivery is verified alone and
	// handled without a token.
	for label, refusal := range map[string]func(url.Values) (int, string){
		"the actor token": oauthError(http.StatusBadRequest, "invalid_token", "actor token validation failed: expired"),
		"no exchanger":    oauthError(http.StatusBadRequest, "invalid_request", "no matching issuer"),
		"lookup down":     oauthError(http.StatusServiceUnavailable, "temporarily_unavailable", "retry later"),
	} {
		ex := &exchangeServer{token: refusal, verify: verified}
		got, err := ex.start(t).Take(ctx, signature, body, true)
		if err != nil || got.RepositoryToken != "" || got.InstallationID != "77" {
			t.Errorf("%s: %+v, %v; want a verified delivery with no token", label, got, err)
		}
		// And it says the token is missing for want of an answer, not
		// because the repository gets none.
		if got != nil && got.ExchangeErr == nil {
			t.Errorf("%s: the verdict does not say the exchange gave no answer", label)
		}

		// And when that says it is not GitHub's, it is not.
		ex = &exchangeServer{token: refusal, verify: oauthError(http.StatusBadRequest, "invalid_token", "no")}
		if _, err := ex.start(t).Take(ctx, signature, body, true); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s, then not verified: %v, want ErrInvalid", label, err)
		}

		// With no answer at all the delivery is neither trusted nor forged.
		ex = &exchangeServer{token: refusal, verify: oauthError(http.StatusUnauthorized, "invalid_client", "who")}
		if got, err := ex.start(t).Take(ctx, signature, body, true); err == nil || errors.Is(err, ErrInvalid) || got != nil {
			t.Errorf("%s, then no verification: %+v, %v; want a plain error", label, got, err)
		}
	}
}

// A delivery about no repository is verified and never exchanged.
func TestTakeVerifiesADeliveryOfNoRepository(t *testing.T) {
	ctx := context.Background()
	ex := &exchangeServer{verify: verified}
	got, err := ex.start(t).Take(ctx, signature, body, false)
	if err != nil || got.RepositoryToken != "" || got.InstallationID != "77" || got.App != "syslink-github" || got.ExchangeErr != nil {
		t.Fatalf("Take: %+v, %v", got, err)
	}
	if len(ex.tokenForms) != 0 || len(ex.verifyForms) != 1 {
		t.Fatalf("calls: %d exchanges, %d verifications; want one verification", len(ex.tokenForms), len(ex.verifyForms))
	}
	sent, _ := Subject(signature, body) //nolint:errcheck // checked in TestSubject
	if form := ex.verifyForms[0]; form.Get("delivery") != sent || form.Get("actor_token") != theLink {
		t.Errorf("verification form = %v", form)
	}

	ex = &exchangeServer{verify: oauthError(http.StatusBadRequest, "invalid_token", "no")}
	if _, err := ex.start(t).Take(ctx, signature, body, false); !errors.Is(err, ErrInvalid) {
		t.Errorf("not GitHub's: %v, want ErrInvalid", err)
	}
	for label, answer := range map[string]func(url.Values) (int, string){
		"not a verifier":    oauthError(http.StatusUnauthorized, "invalid_client", "who"),
		"not configured":    oauthError(http.StatusNotFound, "not_found", "no"),
		"a 200 that is not": func(url.Values) (int, string) { return http.StatusOK, `{"verified":false}` },
		"garbage":           func(url.Values) (int, string) { return http.StatusOK, `<html>` },
	} {
		ex := &exchangeServer{verify: answer}
		if got, err := ex.start(t).Take(ctx, signature, body, false); err == nil || errors.Is(err, ErrInvalid) || got != nil {
			t.Errorf("%s: %+v, %v; want a plain error", label, got, err)
		}
	}
}

// Nothing is sent for a delivery that cannot be one, or with no identity.
func TestTakeSendsNothingItCannot(t *testing.T) {
	ex := &exchangeServer{}
	v := ex.start(t)
	if _, err := v.Take(context.Background(), "", body, true); !errors.Is(err, ErrInvalid) {
		t.Errorf("no signature: %v, want ErrInvalid", err)
	}
	v.identity = identity("")
	if _, err := v.Take(context.Background(), signature, body, true); err == nil || errors.Is(err, ErrInvalid) {
		t.Errorf("no identity: %v, want a plain error", err)
	}
	if len(ex.tokenForms)+len(ex.verifyForms) != 0 {
		t.Error("the exchange was called")
	}
}

// What is asked for is the caller's: another service asks for its own
// audience and scopes, as a function for an identity.
func TestTakeAsksForWhatTheServiceWorksWith(t *testing.T) {
	var form url.Values
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parsing the form: %v", err)
		}
		form = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"read-token","token_type":"Bearer","expires_in":3600}`) //nolint:errcheck // test server
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	scopes := []string{readScope}
	v := New(IdentityFunc(func(context.Context) (string, error) { return "miniprow", nil }), srv.URL, "https://stash.example", scopes...)
	scopes[0] = "attestations:write" // the caller's slice is not the Verifier's
	got, err := v.Take(context.Background(), signature, body, true)
	if err != nil || got.RepositoryToken != "read-token" {
		t.Fatalf("Take: %+v, %v", got, err)
	}
	for field, want := range map[string]string{
		"actor_token": "miniprow", "audience": "https://stash.example", "scope": readScope,
	} {
		if form.Get(field) != want {
			t.Errorf("%s = %q, want %q", field, form.Get(field), want)
		}
	}
}

// The token rides the context of the work its delivery started.
func TestRepositoryTokenContext(t *testing.T) {
	ctx := context.Background()
	if got := RepositoryToken(ctx); got != "" {
		t.Errorf("a bare context carries %q", got)
	}
	if WithRepositoryToken(ctx, "") != ctx {
		t.Error("an empty token made a new context")
	}
	if got := RepositoryToken(WithRepositoryToken(ctx, "tok")); got != "tok" {
		t.Errorf("token = %q", got)
	}
}

// A delivery is exchanged again for another token it is worth: the request
// carries the delivery and this service as the actor, for the audience and
// scopes asked this time, not the ones Take asks.
func TestExchangeAsksForAnotherToken(t *testing.T) {
	ex := &exchangeServer{token: func(url.Values) (int, string) {
		return http.StatusOK, `{"access_token":"signing-token","token_type":"Bearer","expires_in":600}`
	}}
	v := ex.start(t)
	subject, err := Subject(signature, body)
	if err != nil {
		t.Fatal(err)
	}

	token, err := v.Exchange(context.Background(), subject, "sigstore")
	if err != nil || token != "signing-token" {
		t.Fatalf("Exchange = %q, %v", token, err)
	}
	if len(ex.tokenForms) != 1 || len(ex.verifyForms) != 0 {
		t.Fatalf("%d exchange(s) and %d verification(s), want one exchange", len(ex.tokenForms), len(ex.verifyForms))
	}
	form := ex.tokenForms[0]
	if form.Get("subject_token") != subject || form.Get("subject_token_type") != SubjectTokenType ||
		form.Get("actor_token") != theLink || form.Get("audience") != "sigstore" ||
		form.Get("scope") != "" || form.Get("resource") != "" {
		t.Errorf("form = %v, want the delivery, the actor, the audience asked and nothing else", form)
	}

	if _, err := v.Exchange(context.Background(), subject, "https://other.example", readScope); err != nil {
		t.Fatal(err)
	}
	if got := ex.tokenForms[1]; got.Get("audience") != "https://other.example" || got.Get("scope") != readScope {
		t.Errorf("form = %v, want the audience and the scope asked", got)
	}
}

// The exchange's refusals read as they do for Take, and nothing is asked
// without a delivery, an audience or an identity.
func TestExchangeReadsTheExchangesRefusal(t *testing.T) {
	subject, err := Subject(signature, body)
	if err != nil {
		t.Fatal(err)
	}
	for label, tc := range map[string]struct {
		answer func(url.Values) (int, string)
		want   error
	}{
		"a forged delivery":  {oauthError(http.StatusUnauthorized, "invalid_token", "the delivery does not verify"), ErrInvalid},
		"nothing to sign as": {oauthError(http.StatusForbidden, "invalid_scope", "service account is disabled"), ErrNotOnboarded},
		"not onboarded":      {oauthError(http.StatusBadRequest, "invalid_target", "no tenant"), ErrNotOnboarded},
	} {
		ex := &exchangeServer{token: tc.answer}
		token, err := ex.start(t).Exchange(context.Background(), subject, "sigstore")
		if !errors.Is(err, tc.want) || token != "" {
			t.Errorf("%s: %q, %v; want %v", label, token, err, tc.want)
		}
		// A repository the platform knows and denies is told apart from
		// one it does not work with.
		if got, want := errors.Is(err, ErrRefused), label == "nothing to sign as"; got != want {
			t.Errorf("%s: refused = %t, want %t (%v)", label, got, want, err)
		}
	}

	ex := &exchangeServer{token: oauthError(http.StatusServiceUnavailable, "temporarily_unavailable", "lookup down")}
	if _, err := ex.start(t).Exchange(context.Background(), subject, "sigstore"); err == nil || errors.Is(err, ErrInvalid) || errors.Is(err, ErrNotOnboarded) {
		t.Errorf("an exchange that gave no answer: %v; want an error that is neither refusal", err)
	}

	ex = &exchangeServer{}
	v := ex.start(t)
	if _, err := v.Exchange(context.Background(), "", "sigstore"); !errors.Is(err, ErrInvalid) {
		t.Errorf("no delivery: %v, want ErrInvalid", err)
	}
	if _, err := v.Exchange(context.Background(), subject, ""); err == nil {
		t.Error("no audience: exchanged")
	}
	v.identity = identity("")
	if _, err := v.Exchange(context.Background(), subject, "sigstore"); err == nil {
		t.Error("no identity: exchanged")
	}
	if len(ex.tokenForms) != 0 {
		t.Errorf("%d request(s) sent that could not be made", len(ex.tokenForms))
	}
}

func TestDeliveryContext(t *testing.T) {
	ctx := context.Background()
	if Delivery(ctx) != "" || Delivery(WithDelivery(ctx, "")) != "" {
		t.Error("a context without a delivery carries one")
	}
	with := WithRepositoryToken(WithDelivery(ctx, "sig.body"), "tok")
	if Delivery(with) != "sig.body" || RepositoryToken(with) != "tok" {
		t.Errorf("delivery %q token %q, want both kept apart", Delivery(with), RepositoryToken(with))
	}
}
