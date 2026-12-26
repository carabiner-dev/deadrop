// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/chainguard-dev/clog"
	"github.com/policylabs/signer/sts"
)

// IdentityEnvVar names the environment variable that says which identity a
// client exchanges from: IdentityUser, IdentityWorkload, or unset to let
// ResolveSubject choose.
const IdentityEnvVar = "CARABINER_IDENTITY"

// The identities a client may exchange for a service token.
const (
	// IdentityUser is the stored Carabiner identity: what a login left in
	// the server's session, or CARABINER_CREDENTIALS.
	IdentityUser = "user"

	// IdentityWorkload is the token the platform the process runs on gives
	// it (a GitHub Actions or GitLab job, a Google service account), minted
	// for the exchange server and exchanged as it is, in one hop, for the
	// service token. The server issues it as the account that identity is
	// bound to. Nothing is stored.
	IdentityWorkload = "workload"
)

// ErrNoWorkloadIdentity is returned when the platform the process runs on
// gives it no identity token.
var ErrNoWorkloadIdentity = errors.New(
	"no workload identity found (in CI, ensure the workload has permission to mint OIDC tokens)",
)

// AmbientToken asks the registered STS providers (sts.Ordered from
// policylabs/signer), in their order, for an identity token minted for the
// audience. It returns the first one and the name of its provider, or
// ErrNoWorkloadIdentity when no provider finds its environment.
func AmbientToken(ctx context.Context, audience string) (token, provider string, err error) {
	for _, named := range sts.Ordered() {
		idpToken, err := named.Provider.Provide(ctx, audience)
		if err != nil {
			return "", "", fmt.Errorf("reading ambient credentials from %s: %w", named.Name, err)
		}
		if idpToken == nil || idpToken.RawString == "" {
			continue
		}
		return idpToken.RawString, named.Name, nil
	}
	return "", "", ErrNoWorkloadIdentity
}

// WorkloadTokenSource is a TokenSource of the workload's own identity
// token, minted for the exchange server each time it is asked. Given to a
// ServiceTokenSource (WithServiceIdentitySource) it makes the exchange a
// direct one, from the workload's token to the service token.
type WorkloadTokenSource struct {
	serverURL string

	// first is a token already read while choosing the subject, handed out
	// once so that choosing costs no second request.
	mu    sync.Mutex
	first string
}

// NewWorkloadTokenSource returns the workload's token source for the
// exchange server at serverURL.
func NewWorkloadTokenSource(serverURL string) *WorkloadTokenSource {
	return &WorkloadTokenSource{serverURL: serverURL}
}

func (w *WorkloadTokenSource) Token(ctx context.Context) (string, error) {
	if w.serverURL == "" {
		return "", errors.New("server URL is required")
	}
	w.mu.Lock()
	token := w.first
	w.first = ""
	w.mu.Unlock()
	if token != "" {
		return token, nil
	}
	token, provider, err := AmbientToken(ctx, w.serverURL)
	if err != nil {
		return "", err
	}
	clog.FromContext(ctx).Debug("Using the workload's identity", "provider", provider)
	return token, nil
}

// Subject is the identity a client exchanges from.
type Subject struct {
	// Kind is IdentityUser or IdentityWorkload.
	Kind string

	// Source gives the subject token of the exchange.
	Source TokenSource
}

// Workload reports whether the subject is the workload's own identity. A
// client then asks for nothing a Carabiner identity would tell it (its
// organizations), and keeps the exchanged token off the disk: it is the
// account's, not the session's.
func (s *Subject) Workload() bool {
	return s.Kind == IdentityWorkload
}

// ResolveSubject says which identity a client exchanges from at serverURL.
//
// The mode is IdentityUser or IdentityWorkload to pin one; empty reads
// CARABINER_IDENTITY, and when that is unset too the stored identity is
// used if there is one (a login earlier in a pipeline is honored, as on a
// workstation), and the workload's own when there is none. With neither
// the subject is the stored identity, whose absence the exchange reports
// as a login being required.
//
// Pinning matters where steps share a home directory: a step that must act
// as the account its workload is bound to says so, whatever an earlier
// step logged in as.
func ResolveSubject(ctx context.Context, serverURL, mode string) (*Subject, error) {
	if serverURL == "" {
		return nil, errors.New("server URL is required")
	}
	if mode == "" {
		mode = os.Getenv(IdentityEnvVar)
	}
	user := &Subject{Kind: IdentityUser, Source: ServerTokenSource(serverURL)}
	workload := NewWorkloadTokenSource(serverURL)

	switch mode {
	case IdentityUser:
		return user, nil
	case IdentityWorkload:
		return &Subject{Kind: IdentityWorkload, Source: workload}, nil
	case "":
	default:
		return nil, fmt.Errorf("unknown identity %q: it is %q or %q", mode, IdentityUser, IdentityWorkload)
	}

	if token, err := user.Source.Token(ctx); err == nil && tokenUsable(token) {
		return user, nil
	}
	token, provider, err := AmbientToken(ctx, serverURL)
	switch {
	case errors.Is(err, ErrNoWorkloadIdentity):
		return user, nil
	case err != nil:
		return nil, err
	}
	clog.FromContext(ctx).Debug("No stored identity, using the workload's", "provider", provider)
	workload.first = token
	return &Subject{Kind: IdentityWorkload, Source: workload}, nil
}

// tokenUsable reports whether a stored identity has not expired. One that
// has is no identity: a pipeline falls through to its workload's.
func tokenUsable(token string) bool {
	exp, err := extractExpiry(token)
	return err == nil && exp.After(time.Now())
}
