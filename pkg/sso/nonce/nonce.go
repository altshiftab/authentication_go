// Package nonce derives the nonce of an OpenID Connect authorization request from its flow's PKCE
// code verifier.
//
// A nonce binds the ID token to the browser session that asked for it: the provider writes into the
// token the value the request carried, and the callback compares the two. OpenID Connect Core
// section 15.5.2 suggests deriving it from a secret the session already holds rather than storing
// one more. The code verifier is that secret: it never leaves the server before the code is
// redeemed, it is stored with the flow the callback cookie names, and the callback reads it anyway
// to redeem the code. So the nonce is the hash of the verifier, under a label of its own so that it
// is not the PKCE challenge, which is the hash of the verifier alone.
package nonce

import (
	"crypto/sha256"
	"encoding/base64"
)

// label sets the nonce apart from the S256 code challenge of the same verifier.
const label = "authentication_go sso nonce\x00"

// FromCodeVerifier is the nonce of the flow whose code verifier it is, as base64url without padding.
func FromCodeVerifier(codeVerifier string) string {
	sum := sha256.Sum256([]byte(label + codeVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
