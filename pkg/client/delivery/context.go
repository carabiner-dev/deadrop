// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package delivery

import "context"

type tokenKey struct{}

// WithRepositoryToken returns a context carrying the repository's token a
// delivery was exchanged for, for the work that delivery starts to act as
// the repository with. An empty token changes nothing.
func WithRepositoryToken(ctx context.Context, token string) context.Context {
	if token == "" {
		return ctx
	}
	return context.WithValue(ctx, tokenKey{}, token)
}

// RepositoryToken returns the repository's token the context carries, ""
// when it carries none.
func RepositoryToken(ctx context.Context) string {
	token, _ := ctx.Value(tokenKey{}).(string) //nolint:errcheck // absent is ""
	return token
}
