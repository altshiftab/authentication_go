// Package token makes and reads the bearer tokens an identity provider presents to a SCIM endpoint.
//
// A token is a prefix that says what it is -- so that a secret scanner finds one pasted where it
// should not be, and a person reading one knows what it opens -- followed by 32 random bytes in
// base64url. Only its SHA-256 is stored: the token is shown once, when it is made, and a stolen copy
// of the store opens nothing. With that much randomness a fast hash suffices; there is nothing to
// guess.
package token

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// randomBytes is how many random bytes a token carries.
const randomBytes = 32

// encodedLength is how long the random part of a token is, in base64url without padding.
var encodedLength = base64.RawURLEncoding.EncodedLen(randomBytes)

// ErrRefused is the refusal of a token a verifier does not admit: one it does not know, or one that
// has expired or been revoked. Which of those it was is for the log alone, since knowing it says
// something about the token to whoever holds it.
var ErrRefused = errors.New("token refused")

// Generate makes a token with the prefix, and the hash of it that is stored.
func Generate(prefix string) (string, []byte) {
	random := make([]byte, randomBytes)
	// Never fails: crypto/rand panics rather than return short.
	_, _ = rand.Read(random)

	token := prefix + base64.RawURLEncoding.EncodeToString(random)

	return token, Hash(token)
}

// Hash is the token's hash, as it is stored and looked up.
func Hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// WellFormed is whether the token is one Generate could have made with the prefix. A token that is
// not is refused before anything is looked up.
func WellFormed(prefix string, token string) bool {
	random, ok := strings.CutPrefix(token, prefix)
	if !ok || len(random) != encodedLength {
		return false
	}

	decoded, err := base64.RawURLEncoding.Strict().DecodeString(random)
	return err == nil && len(decoded) == randomBytes
}
