// Package id_token is an OpenID Connect ID token as the authorization server issues it (OpenID
// Connect Core section 2): a JWT telling one client who signed in, and how, signed with a key of
// its own.
//
// It is made so that nothing but its client takes it for anything. Its audience is the client's
// id, it carries no roles, and it is signed with a key that neither the services accepting
// sessions nor the resources accepting access tokens verify with.
package id_token

import (
	"fmt"
	"time"

	altshiftCryptoInterfaces "github.com/altshiftab/utils_go/pkg/crypto/interfaces"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	altshiftJwtToken "github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/token"
	"github.com/altshiftab/utils_go/pkg/utils"
)

// Type is the token's JOSE type.
const Type = "JWT"

// Token is an ID token's claims.
type Token struct {
	Issuer string
	// Subject is the account signed in, by its id.
	Subject string
	// Audience is the client the token is for, by its id.
	Audience  string
	IssuedAt  time.Time
	ExpiresAt time.Time
	// AuthenticatedAt is when the session's sign-in was made.
	AuthenticatedAt time.Time
	// Nonce is the client's, from its authorization request; empty where it sent none.
	Nonce string
	// MethodReferences are the methods the sign-in was made by; none where they are not known.
	MethodReferences []string
	// EmailAddress is the account's, stated -- as verified, the account being one the service
	// signs in by it -- where the client asked for it; empty otherwise.
	EmailAddress string
}

// Mint signs the token with the signer, naming the key by keyId.
func Mint(token *Token, signer altshiftCryptoInterfaces.NamedSigner, keyId string) (string, error) {
	if token == nil {
		return "", altshiftErrors.NewWithTrace(nil_error.New("token"))
	}
	if utils.IsNil(signer) {
		return "", altshiftErrors.NewWithTrace(nil_error.New("signer"))
	}
	if keyId == "" {
		return "", altshiftErrors.NewWithTrace(empty_error.New("key id"))
	}
	for name, value := range map[string]string{"issuer": token.Issuer, "subject": token.Subject, "audience": token.Audience} {
		if value == "" {
			return "", altshiftErrors.NewWithTrace(empty_error.New(name))
		}
	}
	if token.IssuedAt.IsZero() || token.ExpiresAt.IsZero() || token.AuthenticatedAt.IsZero() {
		return "", altshiftErrors.NewWithTrace(empty_error.New("times"))
	}

	payload := map[string]any{
		"iss":       token.Issuer,
		"sub":       token.Subject,
		"aud":       token.Audience,
		"iat":       token.IssuedAt.Unix(),
		"exp":       token.ExpiresAt.Unix(),
		"auth_time": token.AuthenticatedAt.Unix(),
	}
	if token.Nonce != "" {
		payload["nonce"] = token.Nonce
	}
	if len(token.MethodReferences) != 0 {
		payload["amr"] = token.MethodReferences
	}
	if token.EmailAddress != "" {
		payload["email"] = token.EmailAddress
		payload["email_verified"] = true
	}

	encoded, err := (&altshiftJwtToken.Token{Header: map[string]any{"typ": Type, "kid": keyId}, Payload: payload}).Encode(signer)
	if err != nil {
		return "", altshiftErrors.New(fmt.Errorf("token encode: %w", err))
	}

	return encoded, nil
}
