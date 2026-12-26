// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package credentials

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/policylabs/signer/sts"
	"github.com/stretchr/testify/require"

	"github.com/carabiner-dev/deadrop/pkg/client/exchange"
)

const (
	testWorkloadToken    = "workload.identity.token"
	testWorkloadProvider = "test-workload"
)

// isolateSessions gives the test a home with no session and an
// environment no default provider finds itself in.
func isolateSessions(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv(DefaultCredentialsEnvVar, "")
	t.Setenv(IdentityEnvVar, "")
	disableAmbientEnv(t)
}

// asWorkload makes the process a workload whose platform gives it a token.
func asWorkload(t *testing.T) *fakeSTSProvider {
	t.Helper()
	provider := &fakeSTSProvider{token: testWorkloadToken}
	sts.RegisterProvider(testWorkloadProvider, provider)
	t.Cleanup(func() { sts.UnregisterProvider(testWorkloadProvider, provider) })
	return provider
}

func TestResolveSubject(t *testing.T) {
	ctx := context.Background()
	const server = "https://auth.example.test"

	t.Run("nothing anywhere is the stored identity, to be asked for", func(t *testing.T) {
		isolateSessions(t)
		subject, err := ResolveSubject(ctx, server, "")
		require.NoError(t, err)
		require.False(t, subject.Workload())
		_, err = subject.Source.Token(ctx)
		require.Error(t, err)
	})

	t.Run("a workload with no stored identity is itself", func(t *testing.T) {
		isolateSessions(t)
		provider := asWorkload(t)
		subject, err := ResolveSubject(ctx, server, "")
		require.NoError(t, err)
		require.True(t, subject.Workload())
		require.Equal(t, server, provider.audience, "the token is minted for the exchange server")

		// The token read while choosing is handed out, then a fresh one.
		provider.token = "a.later.token"
		token, err := subject.Source.Token(ctx)
		require.NoError(t, err)
		require.Equal(t, testWorkloadToken, token)
		token, err = subject.Source.Token(ctx)
		require.NoError(t, err)
		require.Equal(t, "a.later.token", token)
	})

	t.Run("a stored identity comes first", func(t *testing.T) {
		isolateSessions(t)
		asWorkload(t)
		identity := createTestJWT(time.Now().Add(time.Hour))
		require.NoError(t, SaveIdentity(server, identity))
		subject, err := ResolveSubject(ctx, server, "")
		require.NoError(t, err)
		require.False(t, subject.Workload())
		token, err := subject.Source.Token(ctx)
		require.NoError(t, err)
		require.Equal(t, identity, token)

		// Unless the workload is asked for, by argument or environment.
		subject, err = ResolveSubject(ctx, server, IdentityWorkload)
		require.NoError(t, err)
		require.True(t, subject.Workload())
		t.Setenv(IdentityEnvVar, IdentityWorkload)
		subject, err = ResolveSubject(ctx, server, "")
		require.NoError(t, err)
		require.True(t, subject.Workload())
		// The argument wins over the environment.
		subject, err = ResolveSubject(ctx, server, IdentityUser)
		require.NoError(t, err)
		require.False(t, subject.Workload())
	})

	t.Run("an expired stored identity is none", func(t *testing.T) {
		isolateSessions(t)
		asWorkload(t)
		t.Setenv(DefaultCredentialsEnvVar, createTestJWT(time.Now().Add(-time.Hour)))
		subject, err := ResolveSubject(ctx, server, "")
		require.NoError(t, err)
		require.True(t, subject.Workload())
	})

	t.Run("the user pinned on a workload stays the user", func(t *testing.T) {
		isolateSessions(t)
		asWorkload(t)
		subject, err := ResolveSubject(ctx, server, IdentityUser)
		require.NoError(t, err)
		require.False(t, subject.Workload())
	})

	t.Run("the workload pinned where there is none fails when asked", func(t *testing.T) {
		isolateSessions(t)
		subject, err := ResolveSubject(ctx, server, IdentityWorkload)
		require.NoError(t, err)
		_, err = subject.Source.Token(ctx)
		require.ErrorIs(t, err, ErrNoWorkloadIdentity)
	})

	t.Run("a provider that fails is an error, not another identity", func(t *testing.T) {
		isolateSessions(t)
		provider := &fakeSTSProvider{err: errors.New("metadata refused")}
		sts.RegisterProvider(testWorkloadProvider, provider)
		t.Cleanup(func() { sts.UnregisterProvider(testWorkloadProvider, provider) })
		_, err := ResolveSubject(ctx, server, "")
		require.ErrorContains(t, err, "metadata refused")
	})

	t.Run("an unknown identity is refused", func(t *testing.T) {
		isolateSessions(t)
		_, err := ResolveSubject(ctx, server, "robot")
		require.ErrorContains(t, err, "unknown identity")
		_, err = ResolveSubject(ctx, "", "")
		require.Error(t, err)
	})
}

// A service token source given the workload's subject exchanges the
// workload's token directly, for the audience and scope asked.
func TestWorkloadExchangesDirectly(t *testing.T) {
	isolateSessions(t)
	asWorkload(t)
	var subjectToken string
	var audience []string
	service := createTestJWT(time.Now().Add(time.Hour))
	srv := newExchangeServerForLogin(t, service, &subjectToken, &audience)
	defer srv.Close()

	ctx := context.Background()
	subject, err := ResolveSubject(ctx, srv.URL, "")
	require.NoError(t, err)
	require.True(t, subject.Workload())

	source, err := NewServiceTokenSource(
		&exchange.ExchangeRequest{Audience: []string{"https://stash.example.test"}, Scope: []string{"attestations:write"}},
		srv.URL, WithServiceIdentitySource(subject.Source),
	)
	require.NoError(t, err)
	token, err := source.Token(ctx)
	require.NoError(t, err)
	require.Equal(t, service, token)
	require.Equal(t, testWorkloadToken, subjectToken)
	require.Equal(t, []string{"https://stash.example.test"}, audience)

	// Nothing was written to the session.
	_, _, err = LoadIdentity(srv.URL)
	require.Error(t, err)
}
