// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package delivery

import "context"

type (
	tokenKey   struct{}
	subjectKey struct{}
)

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

// WithDelivery returns a context carrying a delivery, as Subject renders
// it, for the work that delivery starts to exchange it again when it comes
// to need another token (Verifier.Exchange). It is the delivery GitHub
// sent and no credential of its own: it is worth something only to the
// service the exchange takes it from. An empty subject changes nothing.
func WithDelivery(ctx context.Context, subject string) context.Context {
	if subject == "" {
		return ctx
	}
	return context.WithValue(ctx, subjectKey{}, subject)
}

// Delivery returns the delivery the context carries, "" when it carries
// none.
func Delivery(ctx context.Context) string {
	subject, _ := ctx.Value(subjectKey{}).(string) //nolint:errcheck // absent is ""
	return subject
}
