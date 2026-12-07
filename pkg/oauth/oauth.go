// Package oauth is an OAuth 2.1 authorization server for the resources of the apps a sign-in
// service fronts -- an app's MCP server, say -- beside the service's own sessions rather than in
// place of them; and, for the logins of the service's operator, an OpenID provider.
//
// Its access tokens are for those resources alone. An access token names one resource as its
// audience and is signed with a key of its own, not the session key, so no service that accepts
// the sign-in service's sessions accepts one; and the flow that issues one never issues a session.
// The user is identified by the session they already have, through the sign-in the service
// already offers.
//
// An identity request -- scope openid, and no resource -- is answered with an ID token instead,
// for a client registered for it (client.Client.Identity): a login of the operator's own that
// signs its users in through this one, as a tenant's login does through the central one. The token
// is signed with a key of its own again, and names the account, its address and how the session
// was signed in, from what the session manager recorded of the sign-in (see IdentityStore). It is
// a token for the client to sign someone in with, not a session: nothing accepts it but the
// client, its audience.
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/utils"
)

// Resource is what an access token may be issued for: an app's protected resource, named by its
// URL (RFC 8707), which is the token's audience.
type Resource struct {
	Url string `json:"url"`
	// Name is what the consent page calls it.
	Name string `json:"name"`
	// Scopes are the scopes a token for it may carry; a request naming none is given all of them.
	Scopes []string `json:"scopes"`
}

// FindResource is the resource of the URL among resources. A request naming no resource is given
// the only one there is, and refused where there are several: guessing which would be guessing what
// the user is asked to consent to.
func FindResource(resources []*Resource, url string) *Resource {
	if url == "" {
		if len(resources) == 1 {
			return resources[0]
		}
		return nil
	}

	for _, resource := range resources {
		if resource != nil && resource.Url == url {
			return resource
		}
	}

	return nil
}

// AllowsScopes says whether every scope asked for is one the resource has.
func (r *Resource) AllowsScopes(scopes []string) bool {
	for _, scope := range scopes {
		if !slices.Contains(r.Scopes, scope) {
			return false
		}
	}
	return true
}

// The scopes of an identity request.
const (
	// ScopeOpenId makes a request an identity request, answered with an ID token.
	ScopeOpenId = "openid"
	// ScopeEmail has the ID token state the account's email address.
	ScopeEmail = "email"
)

// Identity is what an ID token states of a sign-in, carried by an identity request and its code
// from the authorization endpoint to the token endpoint. It is the zero value for a request for a
// resource.
type Identity struct {
	// Nonce is the client's, which the ID token carries back.
	Nonce string
	// EmailAddress is the account's.
	EmailAddress string
	// MethodReferences are the methods the session's sign-in was made by, as "amr" names them.
	MethodReferences []string
	// AuthenticatedAt is when the session's sign-in was made.
	AuthenticatedAt time.Time
}

// IsZero says whether there is nothing of an identity: a request for a resource.
func (i *Identity) IsZero() bool {
	return i == nil || (i.Nonce == "" && i.EmailAddress == "" && len(i.MethodReferences) == 0 && i.AuthenticatedAt.IsZero())
}

// Clone is a copy that shares nothing with the identity.
func (i *Identity) Clone() *Identity {
	if i == nil {
		return nil
	}
	clone := *i
	clone.MethodReferences = slices.Clone(i.MethodReferences)
	return &clone
}

// AuthorizationRequest is an authorization request held between the consent page and the user's
// answer to it.
type AuthorizationRequest struct {
	Id            string
	AccountId     string
	ClientId      string
	ClientName    string
	RedirectUri   string
	State         string
	CodeChallenge string
	// Resource is the resource asked for; empty for an identity request.
	Resource  string
	Scope     string
	ExpiresAt time.Time
	// Identity is what an identity request's ID token is to state; nil for a request for a
	// resource.
	Identity *Identity
	// Accountless is an identity request answered for someone the service vouches for without an
	// account of its own (see authorize_endpoint.SubjectResolver): AccountId is then what the ID
	// token names them by, no account's id. Such a request is answered at once, never held for a
	// consent page.
	Accountless bool
}

// CodeLifetime is how long an authorization code is good for: the client redeems it as it arrives.
const CodeLifetime = time.Minute

// AuthorizationCode is what an authorization code stands for, held under the code's hash until
// it is redeemed.
type AuthorizationCode struct {
	AccountId     string
	ClientId      string
	RedirectUri   string
	CodeChallenge string
	// Resource is the resource the code is for; empty for an identity request's.
	Resource  string
	Scope     string
	ExpiresAt time.Time
	// Identity is what the ID token the code is redeemed for states; nil for a code for a
	// resource.
	Identity *Identity
	// Accountless is a code of an accountless identity request (see AuthorizationRequest): AccountId
	// names no account, and the token endpoint looks for none when the code is redeemed. A store
	// keeps the mark with the code, so that a code for an account is never taken for one without:
	// whether an account by its id exists says nothing about which the code is.
	Accountless bool
}

// ErrAccountlessNotKept is a store asked to keep an accountless code where it was not made to, or an
// accountless request, which no store keeps: one is answered at once, never held for a consent page.
var ErrAccountlessNotKept = errors.New("the store keeps no accountless codes")

// Grant is a client's standing access to one resource on an account's behalf, which its refresh
// tokens renew and revoking ends.
type Grant struct {
	Id        string
	AccountId string
	ClientId  string
	Resource  string
	Scope     string
	// KeyThumbprint binds the grant's tokens to a key (RFC 9449), for a client that has one.
	KeyThumbprint string
	CreatedAt     time.Time
}

var (
	// ErrNotFound is a request, code, refresh token or grant that does not exist, has expired or
	// has been revoked: to the client, all the same.
	ErrNotFound = errors.New("not found")

	// ErrRefreshTokenReused is a refresh token presented after it was spent. Its grant is revoked:
	// only one of the two presenting it can be the client.
	ErrRefreshTokenReused = errors.New("refresh token reused")

	// ErrAccountInactive is a refresh token of an account that is locked or no longer exists.
	ErrAccountInactive = errors.New("account inactive")
)

// ErrIdentityNotKept is a store asked to keep an identity request, or for a sign-in's
// authentication, where it was not made to: its schema may not have the columns for them.
var ErrIdentityNotKept = errors.New("the store keeps no identities")

// Authentication is a session's sign-in as an identity store knows it: what an ID token for the
// session's holder states.
type Authentication struct {
	// EmailAddress is the account's address when the sign-in was made, and AccountEmailAddress
	// the account's address now: an account whose address has changed since is not one the
	// sign-in vouches for.
	EmailAddress        string
	AccountEmailAddress string
	// MethodReferences are the methods the sign-in was made by, as "amr" names them.
	MethodReferences []string
	// AuthenticatedAt is when it was made.
	AuthenticatedAt time.Time
}

// IdentityStore is what the authorization server reads an identity from.
type IdentityStore interface {
	// ActiveAuthentication is the account's authentication by its id, with what was recorded of the
	// sign-in, where it is neither ended nor expired and the account is not locked; ErrNotFound
	// otherwise. One recorded without the details has an empty address and no methods.
	ActiveAuthentication(ctx context.Context, accountId string, authenticationId string) (*Authentication, error)
}

// GrantCheck is what a grant must pass to be renewed. It is asked while the refresh token is held,
// and a database store holds a connection then, so a check must not call the store: that would take
// a second connection, which a bounded pool may never have free.
type GrantCheck func(grant *Grant) error

// Store keeps what the authorization server hands out. Codes and refresh tokens are kept by their
// hashes, never as themselves.
type Store interface {
	InsertAuthorizationRequest(ctx context.Context, request *AuthorizationRequest) (string, error)
	// PopAuthorizationRequest returns the request and removes it, or ErrNotFound.
	PopAuthorizationRequest(ctx context.Context, id string) (*AuthorizationRequest, error)

	InsertAuthorizationCode(ctx context.Context, codeHash []byte, code *AuthorizationCode) error
	// PopAuthorizationCode returns what the code stands for and removes it, or ErrNotFound: a code
	// is redeemed once.
	PopAuthorizationCode(ctx context.Context, codeHash []byte) (*AuthorizationCode, error)

	// InsertGrant records a grant and its first refresh token, returning the grant's id.
	InsertGrant(ctx context.Context, grant *Grant, refreshTokenHash []byte, refreshTokenExpiresAt time.Time) (string, error)
	// RotateRefreshToken spends a refresh token and records its successor in one step, returning
	// the grant it renews. A token spent before revokes the grant and is ErrRefreshTokenReused; one
	// unknown, expired, or of a revoked grant is ErrNotFound; one of an account that is locked or no
	// longer exists is ErrAccountInactive. check is then asked of the grant, before the token is
	// spent. A refusal, the store's or the check's, leaves the token as it was: it must not cost the
	// client the only token it has.
	RotateRefreshToken(
		ctx context.Context,
		refreshTokenHash []byte,
		newRefreshTokenHash []byte,
		newExpiresAt time.Time,
		now time.Time,
		check GrantCheck,
	) (*Grant, error)
	// RevokeRefreshToken revokes the grant the refresh token renews, spent or not. A token not
	// known is no error: there is nothing left to revoke.
	RevokeRefreshToken(ctx context.Context, refreshTokenHash []byte) error

	// AccountActive says whether the account exists and is not locked.
	AccountActive(ctx context.Context, accountId string) (bool, error)
}

// AuthorizationResponseUrl is the redirect URI with the authorization response's parameters added
// to what query it has, and the issuer among them (RFC 9207), which tells a client talking to
// several servers which one answered.
func AuthorizationResponseUrl(redirectUri string, issuer string, parameters map[string]string) (string, error) {
	u, err := url.Parse(redirectUri)
	if err != nil {
		return "", err
	}

	query := u.Query()
	for name, value := range parameters {
		if value != "" {
			query.Set(name, value)
		}
	}
	query.Set("iss", issuer)
	u.RawQuery = query.Encode()

	return u.String(), nil
}

// IssueAuthorizationCode answers the request with a code: a new secret, kept in the store under its
// hash as standing for what the request asked, good for CodeLifetime from now. The user's answer to
// the consent page and a request of a client that asks no consent are answered alike by it, so a
// code stands for the same whichever way it was issued.
func IssueAuthorizationCode(ctx context.Context, store Store, request *AuthorizationRequest, now time.Time) (string, error) {
	if utils.IsNil(store) {
		return "", altshiftErrors.NewWithTrace(nil_error.New("store"))
	}
	if request == nil {
		return "", altshiftErrors.NewWithTrace(nil_error.New("authorization request"))
	}
	// Someone without an account is vouched for in an ID token alone.
	if request.Accountless && request.Identity == nil {
		return "", altshiftErrors.NewWithTrace(nil_error.New("accountless request identity"))
	}

	code, err := NewSecret()
	if err != nil {
		return "", altshiftErrors.NewWithTrace(fmt.Errorf("new secret: %w", err))
	}

	if err := store.InsertAuthorizationCode(ctx, HashSecret(code), &AuthorizationCode{
		AccountId:     request.AccountId,
		ClientId:      request.ClientId,
		RedirectUri:   request.RedirectUri,
		CodeChallenge: request.CodeChallenge,
		Resource:      request.Resource,
		Scope:         request.Scope,
		ExpiresAt:     now.Add(CodeLifetime),
		Identity:      request.Identity.Clone(),
		Accountless:   request.Accountless,
	}); err != nil {
		return "", altshiftErrors.New(fmt.Errorf("store insert authorization code: %w", err), request.ClientId)
	}

	return code, nil
}

// NewSecret is a value the server hands out to be presented back -- a code or a refresh token: 32
// random bytes, base64url.
func NewSecret() (string, error) {
	data := make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

// HashSecret is what a secret is kept as: its SHA-256. A store's copy is then nothing anyone could
// present.
func HashSecret(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}
