package oauth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/altshiftab/authentication_go/pkg/database/types/oauth_flow"
	"github.com/altshiftab/authentication_go/pkg/oauth"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/client"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/client_resolver"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/endpoint/authorize_endpoint"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/endpoint/decision_endpoint"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/endpoint/jwks_endpoint"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/endpoint/token_endpoint"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/id_token"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/memory_store"
	"github.com/altshiftab/authentication_go/pkg/pkce"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_token"
	ssoNonce "github.com/altshiftab/authentication_go/pkg/sso/nonce"
	ssoTesting "github.com/altshiftab/authentication_go/pkg/sso/testing"
	"github.com/altshiftab/authentication_go/pkg/sso/types/endpoint/callback_endpoint"
	"github.com/altshiftab/authentication_go/pkg/sso/types/endpoint/callback_endpoint/callback_endpoint_config"
	"github.com/altshiftab/authentication_go/pkg/sso/types/endpoint/login_endpoint"
	"github.com/altshiftab/authentication_go/pkg/sso/types/endpoint/login_endpoint/login_endpoint_config"
	"github.com/altshiftab/authentication_go/pkg/sso/types/provider_claims"
	altshiftCryptoEcdsa "github.com/altshiftab/utils_go/pkg/crypto/ecdsa"
	altshiftSqlTesting "github.com/altshiftab/utils_go/pkg/database/sql/testing"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwk/types/key"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwk/types/key_handler"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/authenticator"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/token/authenticated_token"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/token/authenticated_token/authenticated_token_config"
	altshiftOauth2Config "github.com/altshiftab/utils_go/pkg/oauth2/types/config"
	altshiftOauth2Endpoint "github.com/altshiftab/utils_go/pkg/oauth2/types/endpoint"
)

// A tenant's login signing its users in through the central one: an OpenID client of it, public, by
// code and PKCE, at an https address of its own.
const (
	tenantClientId     = "https://login.acme.example.test"
	tenantLoginPath    = "/api/oidc/login"
	tenantCallbackPath = "/api/oidc/callback"
	tenantRedirectUri  = tenantClientId + tenantCallbackPath
	// tenantClientConsenting is the same login registered to have its users asked.
	tenantClientConsenting = "https://login.globex.example.test"
	tenantRedirectConsent  = tenantClientConsenting + tenantCallbackPath
	// plainClientId is a client the server knows that may not ask who the user is.
	plainClientId = "https://plain.example.test"

	authenticationHeader = "X-Test-Authentication"
	authenticationId     = "an-authentication"
	idTokenKeyId         = "id-1"
	tenantVerifier       = "a-tenant-code-verifier-of-at-least-forty-three-characters"
)

// oidcAuthorizer is the session as the central endpoints see it: the account and the sign-in the
// headers name, or nobody.
var oidcAuthorizer = request_parser.New(func(request *http.Request) (*session_token.Token, *response_error.ResponseError) {
	account := request.Header.Get(accountHeader)
	if account == "" {
		return nil, &response_error.ResponseError{ProblemDetail: problem_detail.New(http.StatusUnauthorized)}
	}
	return &session_token.Token{SubjectId: account, AuthenticationId: request.Header.Get(authenticationHeader)}, nil
})

// central is the central login as an OpenID provider: authorize, decision, token and jwks.
type central struct {
	server *httptest.Server
	store  *memory_store.Store
	// verifier checks an ID token by the key the jwks endpoint publishes.
	verifier *altshiftCryptoEcdsa.Method
}

// signedIn is the sign-in the session of the central's account is of, as the session manager
// recorded it.
func signedIn(at time.Time) *oauth.Authentication {
	return &oauth.Authentication{
		EmailAddress:        ssoTesting.EmailAddress,
		AccountEmailAddress: ssoTesting.EmailAddress,
		MethodReferences:    []string{"ext", "mfa"},
		AuthenticatedAt:     at,
	}
}

// newCentral is the central, its authorize endpoint configured further by the options.
func newCentral(t *testing.T, options ...func(*authorize_endpoint.Endpoint)) *central {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa generate key: %v", err)
	}
	signer, err := altshiftCryptoEcdsa.New(privateKey, &privateKey.PublicKey)
	if err != nil || signer == nil {
		t.Fatalf("ecdsa new: %v", err)
	}
	verifier, err := altshiftCryptoEcdsa.New(nil, &privateKey.PublicKey)
	if err != nil || verifier == nil {
		t.Fatalf("ecdsa new (verifier): %v", err)
	}
	published, err := key.NewFromPublicKey(&privateKey.PublicKey, "ES256", idTokenKeyId, "sig")
	if err != nil {
		t.Fatalf("key new from public key: %v", err)
	}

	store := memory_store.New(accountId, otherId)
	store.AddAuthentication(accountId, authenticationId, signedIn(time.Now().Add(-10*time.Minute).Truncate(time.Second)))

	resolver := client_resolver.New(nil, nil,
		&client.Client{Id: tenantClientId, Name: "Acme login", RedirectUris: []string{tenantRedirectUri}, Identity: true, SkipConsent: true},
		&client.Client{Id: tenantClientConsenting, Name: "Globex login", RedirectUris: []string{tenantRedirectConsent}, Identity: true},
		&client.Client{Id: plainClientId, Name: "Plain", RedirectUris: []string{plainClientId + "/callback"}, SkipConsent: true},
	)

	// A server of identities alone: no resource, and no access token key.
	authorize := authorize_endpoint.New()
	authorize.Identities = store
	for _, option := range options {
		option(authorize)
	}
	if err := authorize.Initialize(oidcAuthorizer, issuer, resolver, store, nil); err != nil {
		t.Fatalf("authorize initialize: %v", err)
	}
	decision := decision_endpoint.New()
	if err := decision.Initialize(oidcAuthorizer, issuer, store); err != nil {
		t.Fatalf("decision initialize: %v", err)
	}
	token := token_endpoint.New()
	token.IdTokenSigner, token.IdTokenKeyId = signer, idTokenKeyId
	if err := token.Initialize(issuer, nil, "", store, nil); err != nil {
		t.Fatalf("token initialize: %v", err)
	}
	jwks := jwks_endpoint.New()
	if err := jwks.Initialize(published); err != nil {
		t.Fatalf("jwks initialize: %v", err)
	}

	server := httptest.NewServer(muxPkg.New(authorize.Endpoint.Endpoint, decision.Endpoint.Endpoint, token.Endpoint.Endpoint, jwks.Endpoint.Endpoint))
	t.Cleanup(server.Close)

	return &central{server: server, store: store, verifier: verifier}
}

// send is the reply to a request to the server, following no redirect, as the session's holder
// where account is given.
func send(t *testing.T, server *httptest.Server, method string, target string, headers map[string]string, form url.Values) *reply {
	t.Helper()

	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	request, err := http.NewRequestWithContext(t.Context(), method, target, body)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if form != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}

	httpClient := *server.Client()
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := httpClient.Do(request)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	if response == nil {
		t.Fatal("no response")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	return &reply{status: response.StatusCode, header: response.Header, body: string(data)}
}

// asHolder are the headers of a request by the holder of the central account's session.
func asHolder() map[string]string {
	return map[string]string{accountHeader: accountId, authenticationHeader: authenticationId}
}

// identityQuery is an identity request's query, as the tenant's login would make it.
func identityQuery(clientId string, redirect string, changes map[string]string) string {
	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientId},
		"redirect_uri":          {redirect},
		"state":                 {"a-state"},
		"code_challenge":        {pkce.ChallengeS256(tenantVerifier)},
		"code_challenge_method": {pkce.MethodS256},
		"scope":                 {"openid email"},
		"nonce":                 {ssoNonce.FromCodeVerifier(tenantVerifier)},
	}
	for name, value := range changes {
		if value == "" {
			query.Del(name)
			continue
		}
		query.Set(name, value)
	}
	return query.Encode()
}

// answered is what the user is sent back to the client with, from an authorization response.
func answered(t *testing.T, response *reply, redirect string) url.Values {
	t.Helper()

	if response.status != http.StatusSeeOther {
		t.Fatalf("status %d, want 303: %s", response.status, response.body)
	}
	location, err := url.Parse(response.header.Get("Location"))
	if err != nil || location == nil {
		t.Fatalf("location %q: %v", response.header.Get("Location"), err)
	}
	if location.Scheme+"://"+location.Host+location.Path != redirect {
		t.Fatalf("sent to %s, want %s", location, redirect)
	}
	return location.Query()
}

// redeemIdentity redeems the code as the tenant's login would, with the changes made to the form.
func (c *central) redeemIdentity(t *testing.T, clientId string, code string, changes map[string]string) (int, *token_endpoint.Response, *token_endpoint.ErrorResponse) {
	t.Helper()

	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientId}, "code_verifier": {tenantVerifier}}
	for name, value := range changes {
		form.Set(name, value)
	}
	response := send(t, c.server, http.MethodPost, c.server.URL+token_endpoint.DefaultPath, nil, form)
	if response.status != http.StatusOK {
		var refused token_endpoint.ErrorResponse
		if err := json.Unmarshal([]byte(response.body), &refused); err != nil {
			t.Fatalf("unmarshal error response %q: %v", response.body, err)
		}
		return response.status, nil, &refused
	}
	var issued token_endpoint.Response
	if err := json.Unmarshal([]byte(response.body), &issued); err != nil {
		t.Fatalf("unmarshal token response %q: %v", response.body, err)
	}
	return response.status, &issued, nil
}

// The ID token states the account, its address and how and when the session was signed in, to the
// client alone, signed with the key the jwks endpoint publishes; and nothing else comes with it that
// lasts.
func TestOidc_IdToken(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		scope       string
		nonce       string
		wantPayload func(authenticatedAt time.Time) map[string]any
	}{
		{
			name:  "with the address and a nonce",
			scope: "openid email",
			nonce: ssoNonce.FromCodeVerifier(tenantVerifier),
			wantPayload: func(authenticatedAt time.Time) map[string]any {
				return map[string]any{
					"iss": issuer, "sub": accountId, "aud": tenantClientId, "auth_time": float64(authenticatedAt.Unix()),
					"nonce": ssoNonce.FromCodeVerifier(tenantVerifier), "amr": []any{"ext", "mfa"},
					"email": ssoTesting.EmailAddress, "email_verified": true,
				}
			},
		},
		{
			name:  "with neither",
			scope: "openid",
			wantPayload: func(authenticatedAt time.Time) map[string]any {
				return map[string]any{
					"iss": issuer, "sub": accountId, "aud": tenantClientId, "auth_time": float64(authenticatedAt.Unix()),
					"amr": []any{"ext", "mfa"},
				}
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			c := newCentral(t)
			authenticatedAt := time.Now().Add(-time.Hour).Truncate(time.Second)
			c.store.AddAuthentication(accountId, authenticationId, signedIn(authenticatedAt))

			query := identityQuery(tenantClientId, tenantRedirectUri, map[string]string{"scope": testCase.scope, "nonce": testCase.nonce})
			response := send(t, c.server, http.MethodGet, c.server.URL+authorize_endpoint.DefaultPath+"?"+query, asHolder(), nil)
			code := answered(t, response, tenantRedirectUri).Get("code")
			if code == "" {
				t.Fatalf("%s: no code: %s", testCase.name, response.header.Get("Location"))
			}

			status, issued, refused := c.redeemIdentity(t, tenantClientId, code, nil)
			if status != http.StatusOK || issued == nil {
				t.Fatalf("%s: redeem: %d, %+v", testCase.name, status, refused)
			}
			if issued.RefreshToken != "" || issued.Scope != testCase.scope || issued.AccessToken == "" || issued.TokenType != "Bearer" {
				t.Errorf("%s: response %+v", testCase.name, issued)
			}

			verified, err := authenticated_token.New(issued.IdToken, authenticated_token_config.WithSignatureVerifier(c.verifier))
			if err != nil || verified == nil {
				t.Fatalf("%s: the ID token does not verify: %v", testCase.name, err)
			}
			if verified.Header["typ"] != id_token.Type || verified.Header["kid"] != idTokenKeyId || verified.Header["alg"] != "ES256" {
				t.Errorf("%s: header %v", testCase.name, verified.Header)
			}
			payload := verified.Payload
			issuedAt, _ := payload["iat"].(float64)
			expiresAt, _ := payload["exp"].(float64)
			if expiresAt-issuedAt != token_endpoint.DefaultIdTokenLifetime.Seconds() || time.Since(time.Unix(int64(issuedAt), 0)) > time.Minute {
				t.Errorf("%s: iat %v, exp %v", testCase.name, payload["iat"], payload["exp"])
			}
			delete(payload, "iat")
			delete(payload, "exp")
			if want := testCase.wantPayload(authenticatedAt); !equalJson(payload, want) {
				t.Errorf("%s: payload %v, want %v", testCase.name, payload, want)
			}
		})
	}
}

func equalJson(got any, want any) bool {
	gotData, err := json.Marshal(got, json.Deterministic(true))
	if err != nil {
		return false
	}
	wantData, err := json.Marshal(want, json.Deterministic(true))
	if err != nil {
		return false
	}
	return string(gotData) == string(wantData)
}

// An identity request is refused, and sent back to its client with why, where the client may not
// make one, it asks more than an identity, or the session cannot be vouched for.
func TestOidc_AuthorizeRefusals(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		clientId string
		redirect string
		changes  map[string]string
		headers  map[string]string
		// prepare changes the store before the request.
		prepare   func(store *memory_store.Store)
		wantError string
	}{
		{
			name: "a client not registered for it", clientId: plainClientId, redirect: plainClientId + "/callback",
			wantError: "invalid_scope",
		},
		{name: "a resource beside it", changes: map[string]string{"resource": resource}, wantError: "invalid_target"},
		{name: "a scope beside it", changes: map[string]string{"scope": "openid email vocab"}, wantError: "invalid_scope"},
		{name: "a nonce too long", changes: map[string]string{"nonce": strings.Repeat("n", authorize_endpoint.MaxNonceLength+1)}, wantError: "invalid_request"},
		// Neither a database column nor the ID token's JSON takes them.
		{name: "a nonce that is not UTF-8", changes: map[string]string{"nonce": "\xff"}, wantError: "invalid_request"},
		{name: "a nonce with a control character", changes: map[string]string{"nonce": "a\x00b"}, wantError: "invalid_request"},
		{name: "a session naming no sign-in", headers: map[string]string{accountHeader: accountId}, wantError: "login_required"},
		{
			name:      "an ended sign-in",
			prepare:   func(store *memory_store.Store) { store.EndAuthentication(accountId, authenticationId) },
			wantError: "login_required",
		},
		{
			name: "a sign-in recorded without its details",
			prepare: func(store *memory_store.Store) {
				store.AddAuthentication(accountId, authenticationId, &oauth.Authentication{AccountEmailAddress: ssoTesting.EmailAddress, AuthenticatedAt: time.Now()})
			},
			wantError: "login_required",
		},
		{
			name: "a sign-in recorded without its methods",
			prepare: func(store *memory_store.Store) {
				authentication := signedIn(time.Now())
				authentication.MethodReferences = nil
				store.AddAuthentication(accountId, authenticationId, authentication)
			},
			wantError: "login_required",
		},
		{
			name: "an account whose address changed since",
			prepare: func(store *memory_store.Store) {
				authentication := signedIn(time.Now())
				authentication.AccountEmailAddress = "renamed@example.com"
				store.AddAuthentication(accountId, authenticationId, authentication)
			},
			wantError: "login_required",
		},
		{
			name:      "a locked account",
			prepare:   func(store *memory_store.Store) { store.LockAccount(accountId) },
			wantError: "login_required",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			c := newCentral(t)
			if testCase.prepare != nil {
				testCase.prepare(c.store)
			}
			clientId, redirect := tenantClientId, tenantRedirectUri
			if testCase.clientId != "" {
				clientId, redirect = testCase.clientId, testCase.redirect
			}
			headers := asHolder()
			if testCase.headers != nil {
				headers = testCase.headers
			}

			response := send(t, c.server, http.MethodGet, c.server.URL+authorize_endpoint.DefaultPath+"?"+identityQuery(clientId, redirect, testCase.changes), headers, nil)
			parameters := answered(t, response, redirect)
			if parameters.Get("error") != testCase.wantError || parameters.Get("code") != "" || parameters.Get("state") != "a-state" {
				t.Errorf("%s: sent back %v, want error %s", testCase.name, parameters, testCase.wantError)
			}
		})
	}
}

// A session that cannot vouch for its holder is sent to sign in again, and comes back to the request
// with the new session, which can; a sign-in just made that still cannot is refused instead, so that
// no one is sent round for ever.
func TestOidc_SignInAgain(t *testing.T) {
	t.Parallel()

	signInUrl, err := url.Parse("https://login.example.test/sign-in?provider=microsoft")
	if err != nil {
		t.Fatalf("url parse: %v", err)
	}
	withSignIn := func(endpoint *authorize_endpoint.Endpoint) { endpoint.SignInUrl = signInUrl }
	anHourAgo := time.Now().Add(-time.Hour)

	testCases := []struct {
		name    string
		headers map[string]string
		prepare func(store *memory_store.Store)
		// wantError is the error the client is sent back with, where the user is not sent to sign in.
		wantError string
	}{
		{
			name: "a sign-in recorded without its details",
			prepare: func(store *memory_store.Store) {
				store.AddAuthentication(accountId, authenticationId, &oauth.Authentication{AccountEmailAddress: ssoTesting.EmailAddress, AuthenticatedAt: anHourAgo})
			},
		},
		{
			name: "an account whose address changed since",
			prepare: func(store *memory_store.Store) {
				authentication := signedIn(anHourAgo)
				authentication.AccountEmailAddress = "renamed@example.com"
				store.AddAuthentication(accountId, authenticationId, authentication)
			},
		},
		{name: "an ended sign-in", prepare: func(store *memory_store.Store) { store.EndAuthentication(accountId, authenticationId) }},
		{name: "a session naming no sign-in", headers: map[string]string{accountHeader: accountId}},
		{
			name: "a sign-in just made, recorded without its details",
			prepare: func(store *memory_store.Store) {
				store.AddAuthentication(accountId, authenticationId, &oauth.Authentication{AccountEmailAddress: ssoTesting.EmailAddress, AuthenticatedAt: time.Now()})
			},
			wantError: "login_required",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			c := newCentral(t, withSignIn)
			if testCase.prepare != nil {
				testCase.prepare(c.store)
			}
			headers := asHolder()
			if testCase.headers != nil {
				headers = testCase.headers
			}

			query := identityQuery(tenantClientId, tenantRedirectUri, nil)
			response := send(t, c.server, http.MethodGet, c.server.URL+authorize_endpoint.DefaultPath+"?"+query, headers, nil)
			if testCase.wantError != "" {
				if parameters := answered(t, response, tenantRedirectUri); parameters.Get("error") != testCase.wantError {
					t.Errorf("%s: sent back %v, want error %s", testCase.name, parameters, testCase.wantError)
				}
				return
			}

			if response.status != http.StatusSeeOther {
				t.Fatalf("%s: status %d, want 303 to sign in: %s", testCase.name, response.status, response.body)
			}
			location, err := url.Parse(response.header.Get("Location"))
			if err != nil || location == nil {
				t.Fatalf("%s: location %q: %v", testCase.name, response.header.Get("Location"), err)
			}
			if location.Scheme+"://"+location.Host+location.Path != "https://login.example.test/sign-in" || location.Query().Get("provider") != "microsoft" {
				t.Fatalf("%s: sent to %s, want the sign-in", testCase.name, location)
			}
			back := location.Query().Get("redirect")
			if back != issuer+authorize_endpoint.DefaultPath+"?"+query {
				t.Fatalf("%s: back to %q, want the request", testCase.name, back)
			}

			// Signed in again, the user comes back to the request with a session that vouches.
			c.store.AddAuthentication(accountId, "a-new-authentication", signedIn(time.Now()))
			returned := send(t, c.server, http.MethodGet, c.server.URL+strings.TrimPrefix(back, issuer),
				map[string]string{accountHeader: accountId, authenticationHeader: "a-new-authentication"}, nil)
			if code := answered(t, returned, tenantRedirectUri).Get("code"); code == "" {
				t.Errorf("%s: no code once signed in again: %s", testCase.name, returned.header.Get("Location"))
			}
		})
	}
}

// A server with no identity store refuses every identity request, its resources served as before.
func TestOidc_NoIdentityStore(t *testing.T) {
	t.Parallel()

	h := newHarness(t, &client.Client{Id: tenantClientId, Name: "Acme login", RedirectUris: []string{tenantRedirectUri}, Identity: true, SkipConsent: true})
	response := h.do(t, http.MethodGet, authorize_endpoint.DefaultPath+"?"+identityQuery(tenantClientId, tenantRedirectUri, nil), accountId, nil)
	if parameters := answered(t, response, tenantRedirectUri); parameters.Get("error") != "invalid_scope" {
		t.Errorf("sent back %v, want invalid_scope", parameters)
	}
}

// A code for an ID token is redeemed once, by its client, with its verifier, for no resource, while
// its account is active.
func TestOidc_TokenRefusals(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		clientId string
		changes  map[string]string
		// lock locks the account once the code is issued.
		lock      bool
		replay    bool
		wantError string
	}{
		{name: "a resource asked", changes: map[string]string{"resource": resource}, wantError: "invalid_target"},
		{name: "another client", clientId: tenantClientConsenting, wantError: "invalid_grant"},
		{name: "another verifier", changes: map[string]string{"code_verifier": verifier}, wantError: "invalid_grant"},
		{name: "an account locked since", lock: true, wantError: "invalid_grant"},
		{name: "a code redeemed already", replay: true, wantError: "invalid_grant"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			c := newCentral(t)
			response := send(t, c.server, http.MethodGet, c.server.URL+authorize_endpoint.DefaultPath+"?"+identityQuery(tenantClientId, tenantRedirectUri, nil), asHolder(), nil)
			code := answered(t, response, tenantRedirectUri).Get("code")
			if testCase.lock {
				c.store.LockAccount(accountId)
			}
			if testCase.replay {
				if status, _, refused := c.redeemIdentity(t, tenantClientId, code, nil); status != http.StatusOK {
					t.Fatalf("%s: first redemption: %d, %+v", testCase.name, status, refused)
				}
			}

			clientId := tenantClientId
			if testCase.clientId != "" {
				clientId = testCase.clientId
			}
			status, issued, refused := c.redeemIdentity(t, clientId, code, testCase.changes)
			if status != http.StatusBadRequest || refused == nil || refused.Error != testCase.wantError {
				t.Errorf("%s: %d, %+v, %+v, want %s", testCase.name, status, issued, refused, testCase.wantError)
			}
		})
	}
}

// flows keeps the tenant login's sign-in flows in memory, between its login endpoint and its
// callback.
type flows struct {
	mutex sync.Mutex
	flows map[string]*oauth_flow.Flow
}

func (f *flows) insert(_ context.Context, state string, codeVerifier string, redirectUrl string, expirationDuration time.Duration, _ *sql.DB) (*oauth_flow.Flow, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	expiresAt := time.Now().Add(expirationDuration)
	flow := &oauth_flow.Flow{Id: uuid.New().String(), State: state, CodeVerifier: codeVerifier, RedirectUrl: redirectUrl, ExpiresAt: &expiresAt}
	f.flows[flow.Id] = flow
	return flow, nil
}

func (f *flows) pop(_ context.Context, id string, _ *sql.DB) (*oauth_flow.Flow, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	flow, ok := f.flows[id]
	if !ok {
		// As the oauth_flow table's pop has it.
		return nil, sql.ErrNoRows
	}
	delete(f.flows, id)
	return flow, nil
}

// tenant is a tenant's login: its login endpoint and its callback, an OpenID client of the central.
type tenant struct {
	server   *httptest.Server
	recorder *ssoTesting.Recorder
}

func newTenant(t *testing.T, c *central, clientId string, redirectUri string) *tenant {
	t.Helper()

	base, _, _, _ := ssoTesting.SetUp()
	recorder, err := ssoTesting.NewRecorder(base)
	if err != nil || recorder == nil {
		t.Fatalf("new recorder: %v", err)
	}

	jwksUrl, err := url.Parse(c.server.URL + jwks_endpoint.DefaultPath)
	if err != nil {
		t.Fatalf("url parse: %v", err)
	}
	keyHandler, err := key_handler.New(jwksUrl)
	if err != nil {
		t.Fatalf("key handler new: %v", err)
	}
	idTokenAuthenticator, err := authenticator.NewWithKeyHandler(keyHandler)
	if err != nil {
		t.Fatalf("authenticator new with key handler: %v", err)
	}

	// A public client: no secret, its id sent in the token request's body.
	oauthConfig := &altshiftOauth2Config.Config{
		ClientID:    clientId,
		RedirectURL: redirectUri,
		Endpoint: altshiftOauth2Endpoint.Endpoint{
			AuthURL:   c.server.URL + authorize_endpoint.DefaultPath,
			TokenURL:  c.server.URL + token_endpoint.DefaultPath,
			AuthStyle: altshiftOauth2Endpoint.AuthStyleInParams,
		},
		Scopes: []string{oauth.ScopeOpenId, oauth.ScopeEmail},
	}

	kept := &flows{flows: map[string]*oauth_flow.Flow{}}
	login, err := login_endpoint.New(
		tenantLoginPath, tenantCallbackPath,
		login_endpoint_config.WithNonce(true),
		login_endpoint_config.WithInsertOauthFlow(kept.insert),
	)
	if err != nil {
		t.Fatalf("login endpoint new: %v", err)
	}
	if err := login.Initialize(ssoTesting.Domain, oauthConfig, altshiftSqlTesting.NewDb()); err != nil {
		t.Fatalf("login endpoint initialize: %v", err)
	}
	callback, err := callback_endpoint.New[*provider_claims.OidcClaims](
		tenantCallbackPath,
		callback_endpoint_config.WithPopOauthFlow(kept.pop),
		callback_endpoint_config.WithRequireNonce(true),
		callback_endpoint_config.WithIssuers(issuer),
	)
	if err != nil {
		t.Fatalf("callback endpoint new: %v", err)
	}
	if err := callback.Initialize("https://"+ssoTesting.Domain, oauthConfig, idTokenAuthenticator, recorder.Manager); err != nil {
		t.Fatalf("callback endpoint initialize: %v", err)
	}

	server := httptest.NewServer(muxPkg.New(login.Endpoint.Endpoint, callback.Endpoint.Endpoint))
	t.Cleanup(server.Close)

	return &tenant{server: server, recorder: recorder}
}

// A tenant's login signs its user in through the central one: sent to the central's authorization
// endpoint with a nonce, sent back with a code, at once or once the user allows it, and signed in
// with the ID token it redeems the code for -- the session it mints recording the central's address
// and methods of the sign-in.
func TestOidc_TenantSignIn(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		clientId    string
		redirectUri string
		consent     bool
	}{
		{name: "a login the user is not asked about", clientId: tenantClientId, redirectUri: tenantRedirectUri},
		{name: "a login the user is asked about", clientId: tenantClientConsenting, redirectUri: tenantRedirectConsent, consent: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			c := newCentral(t)
			tn := newTenant(t, c, testCase.clientId, testCase.redirectUri)

			// The tenant's login sends the browser to the central with a nonce.
			started := send(t, tn.server, http.MethodGet, tn.server.URL+tenantLoginPath+"?redirect="+url.QueryEscape(ssoTesting.RedirectUrl), nil, nil)
			if started.status != http.StatusFound {
				t.Fatalf("%s: login: %d: %s", testCase.name, started.status, started.body)
			}
			authorizeUrl, err := url.Parse(started.header.Get("Location"))
			if err != nil || authorizeUrl == nil {
				t.Fatalf("%s: login location %q: %v", testCase.name, started.header.Get("Location"), err)
			}
			if authorizeUrl.Query().Get("nonce") == "" || authorizeUrl.Query().Get("scope") != "openid email" {
				t.Fatalf("%s: authorization request %s", testCase.name, authorizeUrl)
			}
			callbackCookies := started.header.Values("Set-Cookie")
			if len(callbackCookies) != 1 {
				t.Fatalf("%s: callback cookies %v", testCase.name, callbackCookies)
			}
			callbackCookie, err := http.ParseSetCookie(callbackCookies[0])
			if err != nil || callbackCookie == nil {
				t.Fatalf("%s: parse set cookie: %v", testCase.name, err)
			}

			// The central answers it, as the holder of the central's session.
			response := send(t, c.server, http.MethodGet, authorizeUrl.String(), asHolder(), nil)
			if testCase.consent {
				if response.status != http.StatusOK || !strings.Contains(response.body, "Sign in to Globex login as "+ssoTesting.EmailAddress) {
					t.Fatalf("%s: no identity consent page: %d: %s", testCase.name, response.status, response.body)
				}
				match := requestIdPattern.FindStringSubmatch(response.body)
				if len(match) != 2 {
					t.Fatalf("%s: no request id: %s", testCase.name, response.body)
				}
				response = send(t, c.server, http.MethodPost, c.server.URL+decision_endpoint.DefaultPath, asHolder(),
					url.Values{"request_id": {match[1]}, "decision": {"allow"}})
			}
			parameters := answered(t, response, testCase.redirectUri)
			if parameters.Get("code") == "" {
				t.Fatalf("%s: no code: %v", testCase.name, parameters)
			}

			// The browser brings the code to the tenant's callback.
			cookie := &http.Cookie{Name: callbackCookie.Name, Value: callbackCookie.Value} //nolint:gosec // G124: a request cookie; its attributes are never sent.
			finished := send(t, tn.server, http.MethodGet, tn.server.URL+tenantCallbackPath+"?"+parameters.Encode(), map[string]string{"Cookie": cookie.String()}, nil)
			if finished.status/100 != 3 || finished.header.Get("Location") != ssoTesting.RedirectUrl {
				t.Fatalf("%s: callback: %d, location %q: %s", testCase.name, finished.status, finished.header.Get("Location"), finished.body)
			}
			if !slices.ContainsFunc(finished.header.Values("Set-Cookie"), func(value string) bool {
				return strings.HasPrefix(value, recorderCookieName(tn)+"=")
			}) {
				t.Errorf("%s: no session cookie: %v", testCase.name, finished.header.Values("Set-Cookie"))
			}

			recorded := tn.recorder.Recorded()
			if len(recorded) != 1 || recorded[0] == nil {
				t.Fatalf("%s: recorded %v", testCase.name, recorded)
			}
			if recorded[0].EmailAddress != ssoTesting.EmailAddress || !slices.Contains(recorded[0].MethodReferences, "mfa") {
				t.Errorf("%s: recorded %+v, want the central's address and its methods", testCase.name, recorded[0])
			}
		})
	}
}

// recorderCookieName is the name of the session cookie the tenant's session manager sets.
func recorderCookieName(tn *tenant) string {
	return tn.recorder.Manager.CookieName
}
