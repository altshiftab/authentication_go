// Package oauth_authorization is what the OAuth authorization server keeps, as tables. Codes and
// refresh tokens are kept by their SHA-256 alone, so that no copy of the database holds anything a
// client could present.
package oauth_authorization

import (
	"time"

	"github.com/altshiftab/authentication_go/pkg/database/types/account"
)

// OauthAuthorizationRequest is an authorization request between the consent page and the user's
// answer to it, minutes long.
//
// An identity request -- one answered with an ID token -- has no resource, its resource empty, and
// what its ID token is to state in the four columns from nonce on, which a request for a resource
// leaves null. Only a store made to keep identities writes or reads them (see
// postgres_store_config.WithIdentity); the columns are there whether or not it is.
type OauthAuthorizationRequest struct {
	Id            string           `postgres:"id,primarykey,type:uuid,default:gen_random_uuid()"`
	Account       *account.Account `postgres:"account,ondelete:CASCADE"`
	ClientId      string           `postgres:"client_id"`
	ClientName    string           `postgres:"client_name"`
	RedirectUri   string           `postgres:"redirect_uri"`
	State         string           `postgres:"state"`
	CodeChallenge string           `postgres:"code_challenge"`
	Resource      string           `postgres:"resource"`
	Scope         string           `postgres:"scope"`
	ExpiresAt     *time.Time       `postgres:"expires_at"`

	Nonce            string     `postgres:"nonce,nullable"`
	EmailAddress     string     `postgres:"email_address,nullable"`
	MethodReferences []string   `postgres:"method_references,nullable"`
	AuthenticatedAt  *time.Time `postgres:"authenticated_at,nullable"`
}

// OauthAuthorizationCode is an authorization code until it is redeemed, a minute at most. A code of
// an identity request is as its request is: see OauthAuthorizationRequest.
type OauthAuthorizationCode struct {
	CodeHash      []byte           `postgres:"code_hash,primarykey"`
	Account       *account.Account `postgres:"account,ondelete:CASCADE"`
	ClientId      string           `postgres:"client_id"`
	RedirectUri   string           `postgres:"redirect_uri"`
	CodeChallenge string           `postgres:"code_challenge"`
	Resource      string           `postgres:"resource"`
	Scope         string           `postgres:"scope"`
	ExpiresAt     *time.Time       `postgres:"expires_at"`

	Nonce            string     `postgres:"nonce,nullable"`
	EmailAddress     string     `postgres:"email_address,nullable"`
	MethodReferences []string   `postgres:"method_references,nullable"`
	AuthenticatedAt  *time.Time `postgres:"authenticated_at,nullable"`
}

// OauthAccountlessAuthorizationCode is an authorization code of an identity request answered for
// someone the service vouches for without an account of its own (see oauth.AuthorizationRequest's
// Accountless), until it is redeemed, a minute at most. It is kept apart from OauthAuthorizationCode,
// whose account is a reference, so that the one is never taken for the other. Subject is what the ID
// token names them by. Only a store made to keep such codes writes or reads it (see
// postgres_store_config.WithAccountless).
type OauthAccountlessAuthorizationCode struct {
	CodeHash      []byte     `postgres:"code_hash,primarykey"`
	Subject       string     `postgres:"subject"`
	ClientId      string     `postgres:"client_id"`
	RedirectUri   string     `postgres:"redirect_uri"`
	CodeChallenge string     `postgres:"code_challenge"`
	Scope         string     `postgres:"scope"`
	ExpiresAt     *time.Time `postgres:"expires_at"`

	Nonce            string     `postgres:"nonce,nullable"`
	EmailAddress     string     `postgres:"email_address,nullable"`
	MethodReferences []string   `postgres:"method_references"`
	AuthenticatedAt  *time.Time `postgres:"authenticated_at"`
}

// OauthGrant is a client's standing access to one resource on an account's behalf.
type OauthGrant struct {
	Id            string           `postgres:"id,primarykey,type:uuid,default:gen_random_uuid()"`
	Account       *account.Account `postgres:"account,ondelete:CASCADE"`
	ClientId      string           `postgres:"client_id"`
	Resource      string           `postgres:"resource"`
	Scope         string           `postgres:"scope"`
	KeyThumbprint string           `postgres:"key_thumbprint,nullable"`
	CreatedAt     *time.Time       `postgres:"created_at,default:now()"`
	Revoked       bool             `postgres:"revoked,default:false"`
}

// OauthRefreshToken is a grant's refresh token. A spent one is kept, marked used, so that its
// coming back is told from a token never issued.
type OauthRefreshToken struct {
	TokenHash  []byte      `postgres:"token_hash,primarykey"`
	OauthGrant *OauthGrant `postgres:"oauth_grant,ondelete:CASCADE"`
	ExpiresAt  *time.Time  `postgres:"expires_at"`
	UsedAt     *time.Time  `postgres:"used_at,nullable"`
}
