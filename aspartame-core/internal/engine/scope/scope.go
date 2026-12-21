// Package scope carries a per-client session scope through request contexts.
// GUI/web instances and separate web logins get separate scopes, so the MAGIC
// client keeps one independent session (and target-side SID) per scope.
package scope

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

type ctxKey struct{}

// With returns a context carrying the given scope id.
func With(ctx context.Context, id string) context.Context {
	if id == "" {
		return ctx
	}
	return context.WithValue(ctx, ctxKey{}, id)
}

// From returns the scope id stored in ctx (empty when absent).
func From(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(ctxKey{}).(string)
	return v
}

// Fingerprint derives a short stable scope id from a token/cookie without
// putting the secret itself into client maps or logs.
func Fingerprint(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:8])
}
