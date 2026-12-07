// Package token_endpoint is the token endpoint (RFC 6749 section 3.2, OAuth 2.1): where a client
// redeems an authorization code, or a refresh token, for an access token to a resource.
//
// A code is redeemed once, by the client it was issued to, for the redirect URI it was sent to,
// with the verifier of the challenge it was asked with. A refresh token is spent as it is used and
// replaced, and one coming back after it was spent revokes its grant. A grant lasts as long as its
// refresh tokens are used, and never longer than its lifetime from when it was given.
//
// A code of an identity request is redeemed for an ID token instead (OpenID Connect Core section
// 3.1.3.3), signed with a key of its own (Endpoint.IdTokenSigner), and for nothing that lasts: no
// grant is given and no refresh token issued, the client signing the user in with the ID token and
// keeping its own session after. The response carries an access token, as a token response must,
// but nothing accepts it: the server has no userinfo endpoint, the ID token stating all the client
// is told.
package token_endpoint

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/altshiftab/authentication_go/pkg/log_options"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/altshiftab/authentication_go/pkg/log_masking"
	"github.com/altshiftab/authentication_go/pkg/oauth"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/access_token"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/id_token"
	"github.com/altshiftab/authentication_go/pkg/pkce"
	altshiftCryptoInterfaces "github.com/altshiftab/utils_go/pkg/crypto/interfaces"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_loader"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_loader/body_setting"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint/initialization_endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/adapter"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/query_extractor"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	"github.com/altshiftab/utils_go/pkg/http/types/http_context_extractor/http_context_extractor_config"
	altshiftOauth2 "github.com/altshiftab/utils_go/pkg/oauth2"
	altshiftReflect "github.com/altshiftab/utils_go/pkg/reflect"
	"github.com/altshiftab/utils_go/pkg/schema"
	"github.com/altshiftab/utils_go/pkg/utils"
)

const (
	DefaultPath = "/oauth/token"

	// errorInvalidGrant is the error for a grant -- a code, a refresh token -- that is not good for
	// what was asked (RFC 6749 section 5.2).
	errorInvalidGrant = "invalid_grant"

	DefaultAccessTokenLifetime  = 15 * time.Minute
	DefaultRefreshTokenLifetime = 30 * 24 * time.Hour
	DefaultGrantLifetime        = 90 * 24 * time.Hour
	// DefaultIdTokenLifetime is how long an ID token is good for: the client reads it as it arrives.
	DefaultIdTokenLifetime = 5 * time.Minute
)

// ErrSharedKeyId is an ID token key named as the access token key is: a client and a resource
// fetching keys by id would take one for the other.
var ErrSharedKeyId = errors.New("the id token key has the access token key's id")

// Response is a token response (RFC 6749 section 5.1).
type Response struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitzero"`
	Scope        string `json:"scope,omitzero"`
	IdToken      string `json:"id_token,omitzero"`
}

// ErrorResponse is a token error response (RFC 6749 section 5.2).
type ErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitzero"`
}

type Endpoint struct {
	*initialization_endpoint.Endpoint
	AccessTokenLifetime  time.Duration
	RefreshTokenLifetime time.Duration
	GrantLifetime        time.Duration
	IdTokenLifetime      time.Duration
	// IdTokenSigner signs the ID tokens codes of identity requests are redeemed for, naming the key
	// by IdTokenKeyId. It is a key of its own, neither the session key nor the access token key, and
	// its public half is what the jwks endpoint publishes. Nil redeems no such code. Set both before
	// Initialize.
	IdTokenSigner altshiftCryptoInterfaces.NamedSigner
	IdTokenKeyId  string
	now           func() time.Time

	// Log is what the endpoint's audit lines carry beside their own fields; see New.
	Log *log_options.Config
}

type issuer struct {
	issuer    string
	signer    altshiftCryptoInterfaces.NamedSigner
	keyId     string
	store     oauth.Store
	resources []*oauth.Resource
}

// Initialize has the endpoint issue tokens as the issuer, signed by the signer under keyId -- a key
// of their own, which no service accepting sessions verifies with -- for the resources only. An
// endpoint that issues ID tokens alone, with IdTokenSigner set, may be given no resource, and then
// no signer.
func (e *Endpoint) Initialize(
	issuerUrl string,
	signer altshiftCryptoInterfaces.NamedSigner,
	keyId string,
	store oauth.Store,
	resources []*oauth.Resource,
) error {
	if issuerUrl == "" {
		return altshiftErrors.NewWithTrace(empty_error.New("issuer"))
	}
	issuesIdTokens := !utils.IsNil(e.IdTokenSigner)
	if issuesIdTokens && e.IdTokenKeyId == "" {
		return altshiftErrors.NewWithTrace(empty_error.New("id token key id"))
	}
	if len(resources) == 0 && !issuesIdTokens {
		return altshiftErrors.NewWithTrace(empty_error.New("resources"))
	}
	if len(resources) != 0 && utils.IsNil(signer) {
		return altshiftErrors.NewWithTrace(nil_error.New("signer"))
	}
	if issuesIdTokens && len(resources) != 0 && keyId == e.IdTokenKeyId {
		return altshiftErrors.NewWithTrace(ErrSharedKeyId, keyId)
	}
	if utils.IsNil(store) {
		return altshiftErrors.NewWithTrace(nil_error.New("store"))
	}
	if e.now == nil {
		e.now = time.Now
	}

	server := &issuer{issuer: issuerUrl, signer: signer, keyId: keyId, store: store, resources: resources}

	e.Handler = func(request *http.Request, body []byte) (*muxResponse.Response, *response_error.ResponseError) {
		ctx := request.Context()

		form, err := url.ParseQuery(string(body))
		if err != nil {
			return e.refuse(ctx, http.StatusBadRequest, "invalid_request", "The request body is no form.")
		}
		// No parameter may be sent twice (RFC 6749 section 3.2): which of the two counts would be a
		// guess.
		for name, values := range form {
			if len(values) > 1 {
				return e.refuse(ctx, http.StatusBadRequest, "invalid_request", fmt.Sprintf("The %s parameter is repeated.", name))
			}
		}

		switch form.Get("grant_type") {
		case "authorization_code":
			return e.redeemCode(ctx, server, form)
		case "refresh_token":
			return e.refresh(ctx, server, form)
		case "":
			return e.refuse(ctx, http.StatusBadRequest, "invalid_request", "A grant type is required.")
		default:
			return e.refuse(ctx, http.StatusBadRequest, "unsupported_grant_type", "The grant type is not supported.")
		}
	}

	e.Initialized = true

	return nil
}

func (e *Endpoint) redeemCode(ctx context.Context, server *issuer, form url.Values) (*muxResponse.Response, *response_error.ResponseError) {
	code, clientId, verifier := form.Get("code"), form.Get("client_id"), form.Get("code_verifier")
	if code == "" || clientId == "" || verifier == "" {
		return e.refuse(ctx, http.StatusBadRequest, "invalid_request", "A code, client id and code verifier are required.")
	}

	authorizationCode, err := server.store.PopAuthorizationCode(ctx, oauth.HashSecret(code))
	if errors.Is(err, oauth.ErrNotFound) {
		return e.refuse(ctx, http.StatusBadRequest, errorInvalidGrant, "The code is invalid or was redeemed already.")
	}
	if err != nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("store pop authorization code: %w", err))}
	}
	if authorizationCode == nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("authorization code"))}
	}

	// The redirect URI is held to the one the code was sent to where the client names one, as an
	// RFC 6749 client does; OAuth 2.1 has it left out, the verifier binding the code instead.
	now := e.now()
	switch redirectUri := form.Get("redirect_uri"); {
	case !now.Before(authorizationCode.ExpiresAt):
		return e.refuse(ctx, http.StatusBadRequest, errorInvalidGrant, "The code has expired.")
	case authorizationCode.ClientId != clientId:
		return e.refuse(ctx, http.StatusBadRequest, errorInvalidGrant, "The code was issued to another client.")
	case redirectUri != "" && authorizationCode.RedirectUri != redirectUri:
		return e.refuse(ctx, http.StatusBadRequest, errorInvalidGrant, "The redirect URI is not the one the code was sent to.")
	case !pkce.ValidVerifier(verifier) || !pkce.MatchesS256(verifier, authorizationCode.CodeChallenge):
		return e.refuse(ctx, http.StatusBadRequest, errorInvalidGrant, "The code verifier does not match the challenge.")
	}
	if authorizationCode.Identity != nil {
		return e.redeemIdentity(ctx, server, form, authorizationCode, now)
	}
	// Someone without an account is vouched for in an ID token alone; a store that kept such a code
	// without its identity is not to be had into granting access on an account's behalf.
	if authorizationCode.Accountless {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("accountless code identity"))}
	}
	if resource := form.Get("resource"); resource != "" && resource != authorizationCode.Resource {
		return e.refuse(ctx, http.StatusBadRequest, "invalid_target", "The resource is not the one the code was issued for.")
	}

	grant := &oauth.Grant{
		AccountId: authorizationCode.AccountId,
		ClientId:  authorizationCode.ClientId,
		Resource:  authorizationCode.Resource,
		Scope:     authorizationCode.Scope,
		CreatedAt: now,
	}
	if err := e.checkGrant(ctx, server, grant); err != nil {
		return e.answer(ctx, err)
	}

	refreshToken, err := oauth.NewSecret()
	if err != nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("new secret: %w", err))}
	}
	scopes := strings.Fields(grant.Scope)
	// Minted before the grant is recorded, so that a grant is never recorded without its tokens
	// having been made.
	issued, err := e.mint(server, grant, scopes, refreshToken)
	if err != nil {
		return e.answer(ctx, err)
	}
	grantId, err := server.store.InsertGrant(ctx, grant, oauth.HashSecret(refreshToken), now.Add(e.refreshTokenLifetime()))
	if err != nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("store insert grant: %w", err))}
	}
	grant.Id = grantId

	e.logIssued(ctx, grant, scopes, "authorization_code")
	return issued, nil
}

// redeemIdentity answers a code of an identity request with an ID token, once its account is found
// still active.
func (e *Endpoint) redeemIdentity(
	ctx context.Context,
	server *issuer,
	form url.Values,
	authorizationCode *oauth.AuthorizationCode,
	now time.Time,
) (*muxResponse.Response, *response_error.ResponseError) {
	if authorizationCode == nil || authorizationCode.Identity == nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("identity"))}
	}
	// The authorization endpoint answers an identity request where the token endpoint cannot: the
	// two were set up apart, and the server's, not the client's, to put right.
	if utils.IsNil(e.IdTokenSigner) {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("id token signer"))}
	}
	if form.Get("resource") != "" {
		return e.refuse(ctx, http.StatusBadRequest, "invalid_target", "The code is for an ID token, not for a resource.")
	}

	// A code issued for someone without an account names none to look for: the store marked it so
	// when it was issued, and only that mark, never an account found missing, lets it past.
	if !authorizationCode.Accountless {
		active, err := server.store.AccountActive(ctx, authorizationCode.AccountId)
		if err != nil {
			return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("store account active: %w", err))}
		}
		if !active {
			return e.refuse(ctx, http.StatusBadRequest, errorInvalidGrant, accountInactiveDescription)
		}
	}

	identity := authorizationCode.Identity
	lifetime := e.idTokenLifetime()
	idToken, err := id_token.Mint(&id_token.Token{
		Issuer:           server.issuer,
		Subject:          authorizationCode.AccountId,
		Audience:         authorizationCode.ClientId,
		IssuedAt:         now,
		ExpiresAt:        now.Add(lifetime),
		AuthenticatedAt:  identity.AuthenticatedAt,
		Nonce:            identity.Nonce,
		MethodReferences: identity.MethodReferences,
		EmailAddress:     identity.EmailAddress,
	}, e.IdTokenSigner, e.IdTokenKeyId)
	if err != nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.New(fmt.Errorf("id token mint: %w", err))}
	}
	accessToken, err := oauth.NewSecret()
	if err != nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("new secret: %w", err))}
	}

	body, err := json.Marshal(&Response{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int64(lifetime / time.Second),
		Scope:       authorizationCode.Scope,
		IdToken:     idToken,
	})
	if err != nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("json marshal (token response): %w", err))}
	}

	slog.InfoContext(ctx, "An OpenID Connect ID token was issued.", e.Log.Attrs(
		e.Log.Event([]string{log_options.CategoryAuthentication}, []string{log_options.TypeStart}, "oauth_token_issuance", log_options.OutcomeSuccess, ""),
		slog.Group("user", slog.String("id", authorizationCode.AccountId)),
		slog.Group("oauth",
			slog.String("grant_type", "authorization_code"),
			slog.String("client_id", authorizationCode.ClientId),
			slog.String("scope", authorizationCode.Scope),
			slog.Bool("identity", true),
		),
	)...)

	return &muxResponse.Response{Body: body, Headers: jsonHeaders(), SensitiveBody: true}, nil
}

func (e *Endpoint) refresh(ctx context.Context, server *issuer, form url.Values) (*muxResponse.Response, *response_error.ResponseError) {
	refreshToken, clientId := form.Get("refresh_token"), form.Get("client_id")
	if refreshToken == "" || clientId == "" {
		return e.refuse(ctx, http.StatusBadRequest, "invalid_request", "A refresh token and client id are required.")
	}

	newRefreshToken, err := oauth.NewSecret()
	if err != nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("new secret: %w", err))}
	}

	// Everything that can refuse the request, and the minting of what answers it, is done before
	// the token is spent: a refusal, or a failure here, leaves the client the token it has, which
	// spent would come back on its retry and revoke the grant.
	now := e.now()
	var (
		scopes []string
		issued *muxResponse.Response
	)
	grant, err := server.store.RotateRefreshToken(
		ctx, oauth.HashSecret(refreshToken), oauth.HashSecret(newRefreshToken), now.Add(e.refreshTokenLifetime()), now,
		func(grant *oauth.Grant) error {
			if grant == nil {
				return altshiftErrors.NewWithTrace(nil_error.New("grant"))
			}
			if grant.ClientId != clientId {
				return &refusal{code: errorInvalidGrant, description: "The refresh token was issued to another client."}
			}
			if !now.Before(grant.CreatedAt.Add(e.grantLifetime())) {
				return &refusal{code: errorInvalidGrant, description: "The grant has expired."}
			}
			if resource := form.Get("resource"); resource != "" && resource != grant.Resource {
				return &refusal{code: "invalid_target", description: "The resource is not the one the grant is for."}
			}

			scopes = strings.Fields(grant.Scope)
			if requested := strings.Fields(form.Get("scope")); len(requested) != 0 {
				for _, scope := range requested {
					if !slices.Contains(scopes, scope) {
						return &refusal{code: "invalid_scope", description: "The scope is more than the grant's."}
					}
				}
				scopes = requested
			}

			// The store has refused an inactive account already; asking it here would take a second
			// connection while the rotation holds one.
			if err := checkResource(server, grant); err != nil {
				return err
			}

			minted, err := e.mint(server, grant, scopes, newRefreshToken)
			if err != nil {
				return err
			}
			issued = minted
			return nil
		},
	)
	switch {
	case errors.Is(err, oauth.ErrRefreshTokenReused):
		// Only one of the two presenting it can be the client, and which cannot be told: the grant
		// is revoked for both, and the client signs the user in again.
		slog.WarnContext(ctx, "A refresh token was presented after it was spent; its grant is revoked.", e.Log.Attrs(
			e.Log.Event([]string{log_options.CategoryAuthentication}, []string{log_options.TypeStart}, "oauth_refresh_token_reuse", log_options.OutcomeFailure, ""),
			slog.Group("oauth", slog.String("client_id", clientId)),
		)...)
		return e.refuse(ctx, http.StatusBadRequest, errorInvalidGrant, "The refresh token was spent already.")
	case errors.Is(err, oauth.ErrNotFound):
		return e.refuse(ctx, http.StatusBadRequest, errorInvalidGrant, "The refresh token is invalid or has expired.")
	case errors.Is(err, oauth.ErrAccountInactive):
		return e.refuse(ctx, http.StatusBadRequest, errorInvalidGrant, accountInactiveDescription)
	case err != nil:
		return e.answer(ctx, err)
	case grant == nil || issued == nil:
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(nil_error.New("renewed grant"))}
	}

	e.logIssued(ctx, grant, scopes, "refresh_token")
	return issued, nil
}

// refusal is a token request refused for what it asked, as against one the server failed to
// answer.
type refusal struct {
	code        string
	description string
}

func (r *refusal) Error() string {
	return r.code + ": " + r.description
}

// answer is the response to an error in answering: a refusal is told to the client, anything else
// is the server's.
func (e *Endpoint) answer(ctx context.Context, err error) (*muxResponse.Response, *response_error.ResponseError) {
	if refused, ok := errors.AsType[*refusal](err); ok && refused != nil {
		return e.refuse(ctx, http.StatusBadRequest, refused.code, refused.description)
	}
	return nil, &response_error.ResponseError{ServerError: err}
}

// accountInactiveDescription is the refusal of a grant whose account is locked or gone.
const accountInactiveDescription = "The account is locked or no longer exists."

// checkGrant refuses a grant whose resource is no longer served or whose account is no longer
// active, as either may have stopped being since the grant was given.
func (e *Endpoint) checkGrant(ctx context.Context, server *issuer, grant *oauth.Grant) error {
	if err := checkResource(server, grant); err != nil {
		return err
	}

	active, err := server.store.AccountActive(ctx, grant.AccountId)
	if err != nil {
		return altshiftErrors.New(fmt.Errorf("store account active: %w", err))
	}
	if !active {
		return &refusal{code: errorInvalidGrant, description: accountInactiveDescription}
	}

	return nil
}

// checkResource refuses a grant whose resource is no longer served.
func checkResource(server *issuer, grant *oauth.Grant) error {
	if oauth.FindResource(server.resources, grant.Resource) == nil {
		return &refusal{code: "invalid_target", description: "The resource is no longer one this server issues tokens for."}
	}
	return nil
}

// mint is the token response for the grant: an access token for its resource, and the refresh
// token that renews it.
func (e *Endpoint) mint(server *issuer, grant *oauth.Grant, scopes []string, refreshToken string) (*muxResponse.Response, error) {
	tokenId, err := oauth.NewSecret()
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("new secret: %w", err))
	}

	now := e.now()
	lifetime := e.accessTokenLifetime()
	accessToken, err := access_token.Mint(&access_token.Token{
		Issuer:        server.issuer,
		Subject:       grant.AccountId,
		Audience:      grant.Resource,
		ClientId:      grant.ClientId,
		Scopes:        scopes,
		Id:            tokenId,
		IssuedAt:      now,
		ExpiresAt:     now.Add(lifetime),
		KeyThumbprint: grant.KeyThumbprint,
	}, server.signer, server.keyId)
	if err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("access token mint: %w", err))
	}

	tokenType := "Bearer"
	if grant.KeyThumbprint != "" {
		tokenType = "DPoP"
	}

	body, err := json.Marshal(&Response{
		AccessToken:  accessToken,
		TokenType:    tokenType,
		ExpiresIn:    int64(lifetime / time.Second),
		RefreshToken: refreshToken,
		Scope:        strings.Join(scopes, " "),
	})
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("json marshal (token response): %w", err))
	}

	return &muxResponse.Response{Body: body, Headers: jsonHeaders(), SensitiveBody: true}, nil
}

func (e *Endpoint) logIssued(ctx context.Context, grant *oauth.Grant, scopes []string, grantType string) {
	slog.InfoContext(ctx, "An OAuth access token was issued.", e.Log.Attrs(
		e.Log.Event([]string{log_options.CategoryAuthentication}, []string{log_options.TypeStart}, "oauth_token_issuance", log_options.OutcomeSuccess, ""),
		slog.Group("user", slog.String("id", grant.AccountId)),
		slog.Group("oauth",
			slog.String("grant_type", grantType),
			slog.String("client_id", grant.ClientId),
			slog.String("resource", grant.Resource),
			slog.String("scope", strings.Join(scopes, " ")),
		),
	)...)
}

// refuse answers with a token error response, which a client reads as RFC 6749 has it rather than
// as a problem detail.
func (e *Endpoint) refuse(ctx context.Context, status int, errorCode string, description string) (*muxResponse.Response, *response_error.ResponseError) {
	slog.InfoContext(ctx, "An OAuth token request was refused.", e.Log.Attrs(
		e.Log.Event([]string{log_options.CategoryAuthentication}, []string{log_options.TypeStart}, "oauth_token_issuance", log_options.OutcomeFailure, ""),
		slog.Group("oauth", slog.String("error", errorCode), slog.String("error_description", description)),
	)...)

	body, err := json.Marshal(&ErrorResponse{Error: errorCode, ErrorDescription: description})
	if err != nil {
		return nil, &response_error.ResponseError{ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("json marshal (error response): %w", err))}
	}
	return &muxResponse.Response{StatusCode: status, Body: body, Headers: jsonHeaders()}, nil
}

func jsonHeaders() []*muxResponse.HeaderEntry {
	return []*muxResponse.HeaderEntry{
		{Name: "Content-Type", Value: "application/json"},
		{Name: "Cache-Control", Value: "no-store", Overwrite: true},
		{Name: "Pragma", Value: "no-cache"},
	}
}

func (e *Endpoint) accessTokenLifetime() time.Duration {
	if e.AccessTokenLifetime > 0 {
		return e.AccessTokenLifetime
	}
	return DefaultAccessTokenLifetime
}

func (e *Endpoint) refreshTokenLifetime() time.Duration {
	if e.RefreshTokenLifetime > 0 {
		return e.RefreshTokenLifetime
	}
	return DefaultRefreshTokenLifetime
}

func (e *Endpoint) idTokenLifetime() time.Duration {
	if e.IdTokenLifetime > 0 {
		return e.IdTokenLifetime
	}
	return DefaultIdTokenLifetime
}

func (e *Endpoint) grantLifetime() time.Duration {
	if e.GrantLifetime > 0 {
		return e.GrantLifetime
	}
	return DefaultGrantLifetime
}

// MaskedUrlParams is empty: a token request is sent in the body.
func (e *Endpoint) MaskedUrlParams() []*schema.Url {
	return nil
}

// MaskedBodyFields are the request's code, verifier and refresh token, and the response's tokens,
// its ID token among them.
func (e *Endpoint) MaskedBodyFields() (*log_masking.BodyFields, error) {
	own := &schema.Url{Path: e.Path}
	return &log_masking.BodyFields{
		Request: []*http_context_extractor_config.MaskedBodyFields{
			{Url: own, Fields: altshiftOauth2.TokenRequestCredentialFields()},
		},
		Response: []*http_context_extractor_config.MaskedBodyFields{
			{Url: own, Fields: altshiftOauth2.TokenResponseCredentialFields()},
		},
	}, nil
}

// MaskedHeaders is nothing: a public client sends no credential in a header.
func (e *Endpoint) MaskedHeaders() []*http_context_extractor_config.MaskedHeader {
	return nil
}

// New makes the endpoint. Its options are log_options' own, there being nothing else about the
// endpoint to configure before it is initialized.
func New(options ...log_options.Option) *Endpoint {
	return &Endpoint{
		Log: log_options.New(options...),
		Endpoint: &initialization_endpoint.Endpoint{
			Endpoint: &endpoint.Endpoint{
				Path:      DefaultPath,
				Method:    http.MethodPost,
				UrlParser: adapter.New(query_extractor.Empty),
				BodyLoader: &body_loader.Loader{
					ContentType: "application/x-www-form-urlencoded",
					Setting:     body_setting.Required,
					MaxBytes:    16 * 1024,
				},
				Public: true,
				Hint: &endpoint.Hint{
					OutputType:        altshiftReflect.TypeOf[Response](),
					OutputContentType: "application/json",
				},
			},
		},
	}
}
