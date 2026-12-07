package oauth_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/altshiftab/authentication_go/pkg/oauth/types/client"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/endpoint/authorize_endpoint"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/id_token"
	ssoNonce "github.com/altshiftab/authentication_go/pkg/sso/nonce"
	ssoTesting "github.com/altshiftab/authentication_go/pkg/sso/testing"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/token/authenticated_token"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/token/authenticated_token/authenticated_token_config"
)

const (
	// handOffHeader stands in for what a service finds whom a request is for in: the subject it
	// names was just signed in for the tenant's login.
	handOffHeader = "X-Test-Hand-Off"
	// memberId is a member of the tenant, whom the central keeps no account of.
	memberId = "a-member-of-the-tenant"
	// memberAddress is the address the member signed in by.
	memberAddress = "member@example.test"
	// handOffCleared is what the resolver has the response clear.
	handOffCleared = "hand-off=; Max-Age=0"
)

var (
	// errNotGiven is the resolver asked of a request it was not given.
	errNotGiven = errors.New("asked of a request it was not given")
	// errUnreadable is the resolver failing to read what it finds whom a request is for in.
	errUnreadable = errors.New("the hand-off could not be read")
)

// handOff is a resolver that finds whom a request is for in a header, as a service finds them in a
// cookie of its own, and counts the times it is asked.
type handOff struct {
	mutex sync.Mutex
	asked int
	// authenticatedAt is when the member signed in.
	authenticatedAt time.Time
	// err is what it answers with in place of a subject.
	err error
}

func (h *handOff) Subject(_ context.Context, request *http.Request, resolved *client.Client, input *authorize_endpoint.UrlInput) (*authorize_endpoint.Subject, error) {
	h.mutex.Lock()
	h.asked++
	h.mutex.Unlock()

	if resolved == nil || input == nil {
		return nil, errNotGiven
	}
	if h.err != nil {
		return nil, h.err
	}
	subject := request.Header.Get(handOffHeader)
	if subject == "" {
		return nil, nil
	}
	return &authorize_endpoint.Subject{
		Id:               subject,
		EmailAddress:     memberAddress,
		MethodReferences: []string{"email"},
		AuthenticatedAt:  h.authenticatedAt,
		Headers:          []*muxResponse.HeaderEntry{{Name: "Set-Cookie", Value: handOffCleared}},
	}, nil
}

func (h *handOff) timesAsked() int {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	return h.asked
}

// Someone the resolver names is answered with a code that names them, without an account of the
// central's and whatever session the browser holds; the resolver is asked only of an identity request
// whose client, address and challenge have been checked, of a client that skips consent; and where it
// names no one, the request is the session's, as without a resolver.
func TestOidc_Accountless(t *testing.T) {
	t.Parallel()

	const (
		// wantMember is a code that names the member, the hand-off cleared.
		wantMember = "member"
		// wantAccount is a code that names the session's account.
		wantAccount = "account"
		// wantOauthError is the request refused to the client.
		wantOauthError = "oauth error"
		// wantStatus is a response of the endpoint's own: no session, or a request it cannot answer.
		wantStatus = "status"
	)

	testCases := []struct {
		name        string
		clientId    string
		redirect    string
		changes     map[string]string
		headers     map[string]string
		resolverErr error
		want        string
		// wantError is the OAuth error, or the status, the request is refused with.
		wantError  string
		wantStatus int
		wantAsked  int
	}{
		{name: "a member with no session", headers: map[string]string{handOffHeader: memberId}, want: wantMember, wantAsked: 1},
		// The hand-off is what was just signed in, and is asked first.
		{
			name:    "a member beside an old session",
			headers: map[string]string{accountHeader: accountId, authenticationHeader: authenticationId, handOffHeader: memberId},
			want:    wantMember, wantAsked: 1,
		},
		{name: "a session, and no member", headers: asHolder(), want: wantAccount, wantAsked: 1},
		// The authorizer's refusal, held until the resolver named no one.
		{name: "neither", want: wantStatus, wantStatus: http.StatusUnauthorized, wantAsked: 1},
		{
			name:     "a client the server does not know",
			clientId: "https://unknown.example.test", redirect: "https://unknown.example.test/callback",
			headers: map[string]string{handOffHeader: memberId}, want: wantStatus, wantStatus: http.StatusBadRequest,
		},
		{
			name:     "an address the client does not have",
			clientId: tenantClientId, redirect: "https://elsewhere.example.test/callback",
			headers: map[string]string{handOffHeader: memberId}, want: wantStatus, wantStatus: http.StatusBadRequest,
		},
		{
			name:    "no challenge",
			changes: map[string]string{"code_challenge": ""},
			headers: map[string]string{handOffHeader: memberId}, want: wantOauthError, wantError: "invalid_request",
		},
		{
			name:    "another response type",
			changes: map[string]string{"response_type": "token"},
			headers: map[string]string{handOffHeader: memberId}, want: wantOauthError, wantError: "unsupported_response_type",
		},
		{
			name:     "a client not registered for identities",
			clientId: plainClientId, redirect: plainClientId + "/callback",
			headers: map[string]string{handOffHeader: memberId}, want: wantOauthError, wantError: "invalid_scope",
		},
		{
			name:    "a scope beside openid",
			changes: map[string]string{"scope": "openid email vocab"},
			headers: map[string]string{handOffHeader: memberId}, want: wantOauthError, wantError: "invalid_scope",
		},
		{
			name:    "a nonce that is not text",
			changes: map[string]string{"nonce": "a\x00b"},
			headers: map[string]string{handOffHeader: memberId}, want: wantOauthError, wantError: "invalid_request",
		},
		// A request held for a consent page names an account; the resolver is not asked of it.
		{
			name:     "a client that asks consent",
			clientId: tenantClientConsenting, redirect: tenantRedirectConsent,
			headers: map[string]string{handOffHeader: memberId}, want: wantStatus, wantStatus: http.StatusUnauthorized,
		},
		{
			name:        "the resolver's refusal",
			headers:     map[string]string{accountHeader: accountId, authenticationHeader: authenticationId, handOffHeader: memberId},
			resolverErr: &authorize_endpoint.RefusalError{ErrorCode: "access_denied", Description: "Not a member."},
			want:        wantOauthError, wantError: "access_denied", wantAsked: 1,
		},
		// A refusal is one, whatever it fails to say.
		{
			name:        "the resolver's refusal without an error code",
			headers:     map[string]string{handOffHeader: memberId},
			resolverErr: &authorize_endpoint.RefusalError{Description: "Not a member."},
			want:        wantOauthError, wantError: "access_denied", wantAsked: 1,
		},
		{
			name:        "the resolver's fault",
			headers:     map[string]string{handOffHeader: memberId},
			resolverErr: errUnreadable,
			want:        wantStatus, wantStatus: http.StatusInternalServerError, wantAsked: 1,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			resolver := &handOff{authenticatedAt: time.Now().Add(-time.Minute).Truncate(time.Second), err: testCase.resolverErr}
			c := newCentral(t, func(endpoint *authorize_endpoint.Endpoint) { endpoint.Subjects = resolver })
			clientId, redirect := tenantClientId, tenantRedirectUri
			if testCase.clientId != "" {
				clientId, redirect = testCase.clientId, testCase.redirect
			}

			response := send(t, c.server, http.MethodGet, c.server.URL+authorize_endpoint.DefaultPath+"?"+identityQuery(clientId, redirect, testCase.changes), testCase.headers, nil)
			if asked := resolver.timesAsked(); asked != testCase.wantAsked {
				t.Errorf("%s: the resolver was asked %d times, want %d", testCase.name, asked, testCase.wantAsked)
			}

			switch testCase.want {
			case wantStatus:
				if response.status != testCase.wantStatus {
					t.Errorf("%s: status %d, want %d: %s", testCase.name, response.status, testCase.wantStatus, response.body)
				}
				return
			case wantOauthError:
				parameters := answered(t, response, redirect)
				if parameters.Get("error") != testCase.wantError || parameters.Get("code") != "" || parameters.Get("state") != "a-state" {
					t.Errorf("%s: sent back %v, want error %s", testCase.name, parameters, testCase.wantError)
				}
				return
			}

			parameters := answered(t, response, redirect)
			code := parameters.Get("code")
			if code == "" || parameters.Get("state") != "a-state" {
				t.Fatalf("%s: sent back %v", testCase.name, parameters)
			}
			cleared := response.header.Get("Set-Cookie") == handOffCleared
			if cleared != (testCase.want == wantMember) {
				t.Errorf("%s: Set-Cookie %q", testCase.name, response.header.Get("Set-Cookie"))
			}

			status, issued, refused := c.redeemIdentity(t, clientId, code, nil)
			if status != http.StatusOK || issued == nil {
				t.Fatalf("%s: redeem: %d, %+v", testCase.name, status, refused)
			}
			verified, err := authenticated_token.New(issued.IdToken, authenticated_token_config.WithSignatureVerifier(c.verifier))
			if err != nil || verified == nil {
				t.Fatalf("%s: the ID token does not verify: %v", testCase.name, err)
			}
			if verified.Header["typ"] != id_token.Type {
				t.Errorf("%s: header %v", testCase.name, verified.Header)
			}
			payload := verified.Payload
			delete(payload, "iat")
			delete(payload, "exp")
			want := map[string]any{
				"iss": issuer, "sub": memberId, "aud": tenantClientId, "auth_time": float64(resolver.authenticatedAt.Unix()),
				"nonce": ssoNonce.FromCodeVerifier(tenantVerifier), "amr": []any{"email"},
				"email": memberAddress, "email_verified": true,
			}
			if testCase.want == wantAccount {
				delete(want, "auth_time")
				want["sub"], want["amr"], want["email"] = accountId, []any{"ext", "mfa"}, ssoTesting.EmailAddress
				delete(payload, "auth_time")
			}
			if !equalJson(payload, want) {
				t.Errorf("%s: payload %v, want %v", testCase.name, payload, want)
			}

			// A code is redeemed once, the member's as any.
			if status, _, refused := c.redeemIdentity(t, clientId, code, nil); status != http.StatusBadRequest || refused == nil || refused.Error != "invalid_grant" {
				t.Errorf("%s: redeemed again: %d, %+v", testCase.name, status, refused)
			}
		})
	}
}

// The member's code is held to the client, its address and the challenge it was issued for, as any.
func TestOidc_AccountlessRedemptionRefusals(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		clientId string
		changes  map[string]string
	}{
		{name: "another client", clientId: tenantClientConsenting},
		{name: "another verifier", changes: map[string]string{"code_verifier": "another-code-verifier-of-at-least-forty-three-characters"}},
		{name: "another redirect uri", changes: map[string]string{"redirect_uri": "https://elsewhere.example.test/callback"}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			resolver := &handOff{authenticatedAt: time.Now().Truncate(time.Second)}
			c := newCentral(t, func(endpoint *authorize_endpoint.Endpoint) { endpoint.Subjects = resolver })
			response := send(t, c.server, http.MethodGet, c.server.URL+authorize_endpoint.DefaultPath+"?"+identityQuery(tenantClientId, tenantRedirectUri, nil), map[string]string{handOffHeader: memberId}, nil)
			code := answered(t, response, tenantRedirectUri).Get("code")
			if code == "" {
				t.Fatalf("%s: no code", testCase.name)
			}

			clientId := tenantClientId
			if testCase.clientId != "" {
				clientId = testCase.clientId
			}
			if status, issued, refused := c.redeemIdentity(t, clientId, code, testCase.changes); status != http.StatusBadRequest || issued != nil || refused == nil || refused.Error != "invalid_grant" {
				t.Errorf("%s: redeemed: %d, %+v, %+v", testCase.name, status, issued, refused)
			}
		})
	}
}
