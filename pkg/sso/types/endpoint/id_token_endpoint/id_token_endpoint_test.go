package id_token_endpoint

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/altshiftab/authentication_go/pkg/redirect_allowance"
	"github.com/altshiftab/authentication_go/pkg/session/types/authentication_method"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager"
	ssoTesting "github.com/altshiftab/authentication_go/pkg/sso/testing"
	"github.com/altshiftab/authentication_go/pkg/sso/types/endpoint/id_token_endpoint/id_token_endpoint_config"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	muxTesting "github.com/altshiftab/utils_go/pkg/http/mux/testing"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/authenticator"
	altshiftJwtToken "github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/token"
	altshiftTestingCmp "github.com/altshiftab/utils_go/pkg/testing/cmp"
)

const (
	defaultPath = "/id-token"

	// The audience and issuer the test tokens are minted with.
	testAudience = "test-client"
	testIssuer   = "aux"
)

var testIssuers = []string{testIssuer}

var sessionManager, idTokenAuthenticator, _, idTokenMethod = ssoTesting.SetUp()

func TestMain(m *testing.M) {
	code := m.Run()
	_ = sessionManager.Db.Close()

	os.Exit(code)
}

func TestEndpoint(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                   string
		args                   *muxTesting.Args
		invalidIdToken         bool
		unverifiedEmailAddress bool
		emptyEmailAddress      bool
		skipIdToken            bool
	}{
		{
			name: "success",
			args: &muxTesting.Args{
				ExpectedStatusCode:     http.StatusNoContent,
				ExpectedHeadersPresent: []string{"Set-Cookie"},
			},
		},
		{
			name: "skip id token",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusBadRequest,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail:    "Missing token header.",
					Extension: map[string]any{"header": "Authorization"},
				},
			},
			skipIdToken: true,
		},
		{
			name: "invalid id token",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusBadRequest,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "Invalid id token.",
				},
			},
			invalidIdToken: true,
		},
		{
			name: "unverified email address",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusForbidden,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The email address that is tied to the id token is unverified or invalid.",
				},
			},
			unverifiedEmailAddress: true,
		},
		{
			name: "empty email address",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			emptyEmailAddress: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testEndpoint, err := New[*ssoTesting.ProviderClaims](defaultPath)
			if err != nil {
				t.Fatalf("new endpoint: %v", err)
			}

			if err := testEndpoint.Initialize(idTokenAuthenticator, sessionManager, testAudience, testIssuers); err != nil {
				t.Fatalf("test endpoint initialize: %v", err)
			}

			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			var tokenString string

			if !testCase.skipIdToken {
				if testCase.invalidIdToken {
					tokenString = "[]"
				} else {
					tokenPayload := map[string]any{
						"iss":      "aux",
						"aud":      "test-client",
						"iat":      time.Now().Add(-1 * time.Minute).Unix(),
						"nbf":      time.Now().Add(-1 * time.Minute).Unix(),
						"exp":      time.Now().Add(10 * time.Minute).Unix(),
						"verified": !testCase.unverifiedEmailAddress,
					}

					var tokenEmailAddress string
					if !testCase.emptyEmailAddress {
						tokenEmailAddress = ssoTesting.EmailAddress
					}
					tokenPayload["email_address"] = tokenEmailAddress

					token := altshiftJwtToken.Token{
						Header: map[string]any{
							"typ": "JWT",
							"kid": ssoTesting.KeyId,
						},
						Payload: tokenPayload,
					}
					tokenString, err = token.Encode(idTokenMethod)
					if err != nil {
						t.Fatalf("token encode: %v", err)
					}
				}
			}

			testCase.args.Path = testEndpoint.Path
			testCase.args.Method = testEndpoint.Method
			if !testCase.skipIdToken {
				testCase.args.Headers = append(
					testCase.args.Headers,
					[2]string{"Authorization", fmt.Sprintf("Bearer %s", tokenString)},
				)
			}

			muxTesting.TestArgs(t, testCase.args, httpServer.URL)
		})
	}
}

func TestInitialize(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                 string
		idTokenAuthenticator *authenticator.AuthenticatorWithKeyHandler
		sessionManager       *session_manager.Manager
		audience             string
		issuers              []string
		wantErr              error
	}{
		{
			name:                 "valid arguments",
			idTokenAuthenticator: idTokenAuthenticator,
			sessionManager:       sessionManager,
			audience:             testAudience,
			issuers:              testIssuers,
		},
		{
			name:                 "nil id token authenticator",
			idTokenAuthenticator: nil,
			sessionManager:       sessionManager,
			audience:             testAudience,
			issuers:              testIssuers,
			wantErr:              nil_error.New("id token authenticator"),
		},
		{
			name:                 "nil session manager",
			idTokenAuthenticator: idTokenAuthenticator,
			sessionManager:       nil,
			audience:             testAudience,
			issuers:              testIssuers,
			wantErr:              nil_error.New("session manager"),
		},
		{
			// Refused at startup: without it, every token the provider signs for anyone is taken.
			name:                 "no audience",
			idTokenAuthenticator: idTokenAuthenticator,
			sessionManager:       sessionManager,
			issuers:              testIssuers,
			wantErr:              empty_error.New("audience"),
		},
		{
			name:                 "no issuers",
			idTokenAuthenticator: idTokenAuthenticator,
			sessionManager:       sessionManager,
			audience:             testAudience,
			wantErr:              empty_error.New("issuers"),
		},
		{
			name:                 "an empty issuer",
			idTokenAuthenticator: idTokenAuthenticator,
			sessionManager:       sessionManager,
			audience:             testAudience,
			issuers:              []string{testIssuer, ""},
			wantErr:              empty_error.New("issuers"),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testEndpoint, err := New[*ssoTesting.ProviderClaims](defaultPath)
			if err != nil {
				t.Fatalf("new endpoint: %v", err)
			}

			err = testEndpoint.Initialize(
				testCase.idTokenAuthenticator,
				testCase.sessionManager,
				testCase.audience,
				testCase.issuers,
			)
			altshiftTestingCmp.CompareErr(t, err, testCase.wantErr)
		})
	}
}

func TestEndpointIdTokenReuse(t *testing.T) {
	t.Parallel()

	testEndpoint, err := New[*ssoTesting.ProviderClaims](defaultPath)
	if err != nil {
		t.Fatalf("new endpoint: %v", err)
	}

	if err := testEndpoint.Initialize(idTokenAuthenticator, sessionManager, testAudience, testIssuers); err != nil {
		t.Fatalf("test endpoint initialize: %v", err)
	}

	mux := &muxPkg.Mux{}
	mux.Add(testEndpoint.Endpoint.Endpoint)
	httpServer := httptest.NewServer(mux)
	defer httpServer.Close()

	token := altshiftJwtToken.Token{
		Header: map[string]any{
			"typ": "JWT",
			"kid": ssoTesting.KeyId,
		},
		Payload: map[string]any{
			"iss":           "aux",
			"aud":           "test-client",
			"iat":           time.Now().Add(-1 * time.Minute).Unix(),
			"nbf":           time.Now().Add(-1 * time.Minute).Unix(),
			"exp":           time.Now().Add(10 * time.Minute).Unix(),
			"verified":      true,
			"email_address": ssoTesting.EmailAddress,
		},
	}
	tokenString, err := token.Encode(idTokenMethod)
	if err != nil {
		t.Fatalf("token encode: %v", err)
	}

	authorizationHeader := [2]string{"Authorization", fmt.Sprintf("Bearer %s", tokenString)}

	muxTesting.TestArgs(t, &muxTesting.Args{
		Path:                   testEndpoint.Path,
		Method:                 testEndpoint.Method,
		Headers:                [][2]string{authorizationHeader},
		ExpectedStatusCode:     http.StatusNoContent,
		ExpectedHeadersPresent: []string{"Set-Cookie"},
	}, httpServer.URL)

	muxTesting.TestArgs(t, &muxTesting.Args{
		Path:               testEndpoint.Path,
		Method:             testEndpoint.Method,
		Headers:            [][2]string{authorizationHeader},
		ExpectedStatusCode: http.StatusConflict,
		ExpectedProblemDetail: &problem_detail.Detail{
			Detail: "This sign-in link has already been used.",
		},
	}, httpServer.URL)
}

// TestEndpointAlgNoneWithValidKid guards against a JWT "alg:none" / algorithm-confusion bypass:
// a token that carries a *valid* key id (so a signing key is actually resolved) but declares
// "alg":"none" and ships no signature. Its claims are otherwise valid and verified, so if the
// signature step were ever skipped the endpoint would mint a session (204 + Set-Cookie, cf. the
// "success" case). It must not. The resolved verifier is bound to the key's algorithm (ES256),
// and authenticated_token.New rejects "none" != "ES256" as a verification error before any
// signature check runs, so the endpoint returns 400 "Invalid id token." and issues no session.
func TestEndpointAlgNoneWithValidKid(t *testing.T) {
	t.Parallel()

	testEndpoint, err := New[*ssoTesting.ProviderClaims](defaultPath)
	if err != nil {
		t.Fatalf("new endpoint: %v", err)
	}

	if err := testEndpoint.Initialize(idTokenAuthenticator, sessionManager, testAudience, testIssuers); err != nil {
		t.Fatalf("test endpoint initialize: %v", err)
	}

	mux := &muxPkg.Mux{}
	mux.Add(testEndpoint.Endpoint.Endpoint)
	httpServer := httptest.NewServer(mux)
	defer httpServer.Close()

	// Forge an unsigned token: a valid kid (so a verifier is resolved) with otherwise-valid,
	// verified claims for the test account, but with "alg":"none".
	headerBytes, err := json.Marshal(map[string]any{
		"typ": "JWT",
		"alg": "none",
		"kid": ssoTesting.KeyId,
	})
	if err != nil {
		t.Fatalf("json marshal (header): %v", err)
	}
	payloadBytes, err := json.Marshal(map[string]any{
		"iss":           "aux",
		"aud":           "test-client",
		"iat":           time.Now().Add(-1 * time.Minute).Unix(),
		"nbf":           time.Now().Add(-1 * time.Minute).Unix(),
		"exp":           time.Now().Add(10 * time.Minute).Unix(),
		"verified":      true,
		"email_address": ssoTesting.EmailAddress,
	})
	if err != nil {
		t.Fatalf("json marshal (payload): %v", err)
	}

	// Unsigned JWS compact serialization: header.payload with an empty signature segment.
	tokenString := base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes) + "."

	muxTesting.TestArgs(t, &muxTesting.Args{
		Path:               testEndpoint.Path,
		Method:             testEndpoint.Method,
		Headers:            [][2]string{{"Authorization", fmt.Sprintf("Bearer %s", tokenString)}},
		ExpectedStatusCode: http.StatusBadRequest,
		ExpectedProblemDetail: &problem_detail.Detail{
			Detail: "Invalid id token.",
		},
		ExpectedHeadersNotPresent: []string{"Set-Cookie"},
	}, httpServer.URL)
}

// TestEndpointRequireOrganization covers refusing an account that belongs to no organization —
// a personal account, which nobody administers and on which therefore no authentication policy can
// be required. The authorization code flow's callback refuses one; this endpoint mints a session
// for the same account without going through that flow, so the requirement has to hold here too or
// the route it is not enforced on is the one an account uses.
func TestEndpointRequireOrganization(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		options      []id_token_endpoint_config.Option
		organization string
		args         *muxTesting.Args
	}{
		{
			name:         "required and present",
			options:      []id_token_endpoint_config.Option{id_token_endpoint_config.WithRequireOrganization(true)},
			organization: ssoTesting.Organization,
			args: &muxTesting.Args{
				ExpectedStatusCode:     http.StatusNoContent,
				ExpectedHeadersPresent: []string{"Set-Cookie"},
			},
		},
		{
			name:    "required and absent",
			options: []id_token_endpoint_config.Option{id_token_endpoint_config.WithRequireOrganization(true)},
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusForbidden,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The account does not belong to an organization.",
				},
				// No session may be minted for a refused sign-in.
				ExpectedHeadersNotPresent: []string{"Set-Cookie"},
			},
		},
		{
			// The default is unchanged: a deployment that has not asked for the requirement keeps
			// admitting an account without an organization.
			name:         "not required and absent",
			organization: "",
			args: &muxTesting.Args{
				ExpectedStatusCode:     http.StatusNoContent,
				ExpectedHeadersPresent: []string{"Set-Cookie"},
			},
		},
	}

	for index, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testEndpoint, err := New[*ssoTesting.ProviderClaims](defaultPath, testCase.options...)
			if err != nil {
				t.Fatalf("new endpoint: %v", err)
			}

			if err := testEndpoint.Initialize(idTokenAuthenticator, sessionManager, testAudience, testIssuers); err != nil {
				t.Fatalf("test endpoint initialize: %v", err)
			}

			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			tokenPayload := map[string]any{
				"iss": "aux",
				"aud": "test-client",
				"iat": time.Now().Add(-1 * time.Minute).Unix(),
				"nbf": time.Now().Add(-1 * time.Minute).Unix(),
				// Distinct per case so that no two tokens hash alike; the session manager refuses a
				// reused id token.
				"exp":           time.Now().Add(time.Duration(20+index) * time.Minute).Unix(),
				"verified":      true,
				"email_address": ssoTesting.EmailAddress,
				"sub":           ssoTesting.Subject,
			}
			if testCase.organization != "" {
				tokenPayload["organization"] = testCase.organization
			}

			token := altshiftJwtToken.Token{
				Header:  map[string]any{"typ": "JWT", "kid": ssoTesting.KeyId},
				Payload: tokenPayload,
			}
			tokenString, err := token.Encode(idTokenMethod)
			if err != nil {
				t.Fatalf("token encode: %v", err)
			}

			testCase.args.Path = testEndpoint.Path
			testCase.args.Method = testEndpoint.Method
			testCase.args.Headers = append(
				testCase.args.Headers,
				[2]string{"Authorization", fmt.Sprintf("Bearer %s", tokenString)},
			)

			muxTesting.TestArgs(t, testCase.args, httpServer.URL)
		})
	}
}

func TestNew(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                    string
		path                    string
		options                 []id_token_endpoint_config.Option
		wantRequireOrganization bool
		wantErr                 bool
	}{
		{name: "success", path: defaultPath},
		{name: "empty path", path: "", wantErr: true},
		{
			// The options are applied rather than accepted and discarded.
			name:                    "require organization",
			path:                    defaultPath,
			options:                 []id_token_endpoint_config.Option{id_token_endpoint_config.WithRequireOrganization(true)},
			wantRequireOrganization: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			testEndpoint, err := New[*ssoTesting.ProviderClaims](tt.path, tt.options...)
			if (err != nil) != tt.wantErr {
				t.Errorf("New() err = %v, wantErr = %v", err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if testEndpoint.RequireOrganization != tt.wantRequireOrganization {
				t.Errorf(
					"RequireOrganization = %v, want %v",
					testEndpoint.RequireOrganization,
					tt.wantRequireOrganization,
				)
			}
		})
	}
}

// TODO: Implement tests
//	- Provider claims unmarshal
//	- Create session error

/*
 * The claims that make an ID token one for this service, held by the endpoint itself. The
 * authenticator the tests share checks the signature and nothing more, as the services' did, so
 * each refusal here is the endpoint's own.
 */
func TestEndpointClaims(t *testing.T) {
	t.Parallel()

	now := time.Now()

	testCases := []struct {
		name string
		// Changes to a token for this service: a nil value removes the claim.
		changes  map[string]any
		accepted bool
	}{
		{name: "a token for this service", accepted: true},
		{
			name:     "an audience list naming this service",
			changes:  map[string]any{"aud": []any{"another-client", testAudience}},
			accepted: true,
		},
		{
			// Compared with no leeway it would refuse a token minted a moment ago by a provider whose
			// clock is a moment ahead, so it is not compared.
			name:     "issued a moment ahead of this clock",
			changes:  map[string]any{"iat": now.Add(5 * time.Second).Unix(), "nbf": now.Add(5 * time.Second).Unix()},
			accepted: true,
		},
		{
			// What any site the user signs in to with the provider receives.
			name:    "a token for another app's client",
			changes: map[string]any{"aud": "another-apps-client-id"},
		},
		{name: "no audience", changes: map[string]any{"aud": nil}},
		{
			name:    "an audience list without this service",
			changes: map[string]any{"aud": []any{"another-client", "yet-another-client"}},
		},
		{name: "an audience that is a number", changes: map[string]any{"aud": 5}},
		{name: "expired an hour ago", changes: map[string]any{"exp": now.Add(-time.Hour).Unix()}},
		{name: "an expiry that is a string", changes: map[string]any{"exp": "1800000000"}},
		{name: "no expiry", changes: map[string]any{"exp": nil}},
		{name: "another issuer", changes: map[string]any{"iss": "https://attacker.example"}},
		{name: "no issuer", changes: map[string]any{"iss": nil}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testEndpoint, err := New[*ssoTesting.ProviderClaims](defaultPath)
			if err != nil {
				t.Fatalf("%s: new endpoint: %v", testCase.name, err)
			}
			if err := testEndpoint.Initialize(idTokenAuthenticator, sessionManager, testAudience, testIssuers); err != nil {
				t.Fatalf("%s: initialize: %v", testCase.name, err)
			}

			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			payload := map[string]any{
				"iss":           testIssuer,
				"aud":           testAudience,
				"iat":           now.Add(-time.Minute).Unix(),
				"nbf":           now.Add(-time.Minute).Unix(),
				"exp":           now.Add(10 * time.Minute).Unix(),
				"verified":      true,
				"email_address": ssoTesting.EmailAddress,
				// Each token distinct, as the endpoint refuses one it has seen before.
				"jti": testCase.name,
			}
			for name, value := range testCase.changes {
				if value == nil {
					delete(payload, name)
					continue
				}
				payload[name] = value
			}

			tokenString, err := (&altshiftJwtToken.Token{
				Header:  map[string]any{"typ": "JWT", "kid": ssoTesting.KeyId},
				Payload: payload,
			}).Encode(idTokenMethod)
			if err != nil {
				t.Fatalf("%s: token encode: %v", testCase.name, err)
			}

			args := &muxTesting.Args{
				Path:    testEndpoint.Path,
				Method:  testEndpoint.Method,
				Headers: [][2]string{{"Authorization", "Bearer " + tokenString}},
			}
			if testCase.accepted {
				args.ExpectedStatusCode = http.StatusNoContent
				args.ExpectedHeadersPresent = []string{"Set-Cookie"}
			} else {
				args.ExpectedStatusCode = http.StatusBadRequest
				args.ExpectedProblemDetail = &problem_detail.Detail{Detail: "Invalid id token."}
			}

			muxTesting.TestArgs(t, args, httpServer.URL)
		})
	}
}

// The methods the provider stated in the token reach what a session manager recording the details
// records, after the service's own.
func TestEndpoint_RecordsProviderMethods(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		amr         []string
		wantMethods []string
	}{
		{name: "stated", amr: []string{"pwd", "mfa"}, wantMethods: []string{authentication_method.Sso, "pwd", "mfa"}},
		{name: "not stated", wantMethods: []string{authentication_method.Sso}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			recorder, err := ssoTesting.NewRecorder(sessionManager)
			if err != nil {
				t.Fatalf("%s: new recorder: %v", testCase.name, err)
			}

			testEndpoint, err := New[*ssoTesting.ProviderClaims](defaultPath)
			if err != nil {
				t.Fatalf("%s: new endpoint: %v", testCase.name, err)
			}
			if err := testEndpoint.Initialize(idTokenAuthenticator, recorder.Manager, testAudience, testIssuers); err != nil {
				t.Fatalf("%s: initialize: %v", testCase.name, err)
			}

			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			payload := map[string]any{
				"iss":           testIssuer,
				"aud":           testAudience,
				"iat":           time.Now().Add(-1 * time.Minute).Unix(),
				"nbf":           time.Now().Add(-1 * time.Minute).Unix(),
				"exp":           time.Now().Add(10 * time.Minute).Unix(),
				"verified":      true,
				"email_address": ssoTesting.EmailAddress,
			}
			if testCase.amr != nil {
				payload["amr"] = testCase.amr
			}
			token := altshiftJwtToken.Token{Header: map[string]any{"typ": "JWT", "kid": ssoTesting.KeyId}, Payload: payload}
			tokenString, err := token.Encode(idTokenMethod)
			if err != nil {
				t.Fatalf("%s: token encode: %v", testCase.name, err)
			}

			muxTesting.TestArgs(t, &muxTesting.Args{
				Path:               testEndpoint.Path,
				Method:             testEndpoint.Method,
				Headers:            [][2]string{{"Authorization", "Bearer " + tokenString}},
				ExpectedStatusCode: http.StatusNoContent,
			}, httpServer.URL)

			recorded := recorder.Recorded()
			if len(recorded) != 1 || recorded[0] == nil || recorded[0].EmailAddress != ssoTesting.EmailAddress ||
				!slices.Equal(recorded[0].MethodReferences, testCase.wantMethods) {
				t.Errorf("%s: recorded %+v, want %s and %q", testCase.name, recorded, ssoTesting.EmailAddress, testCase.wantMethods)
			}
		})
	}
}

// signInToken is an ID token for the test account, minted afresh for each sign-in.
func signInToken(t *testing.T) string {
	t.Helper()

	token := altshiftJwtToken.Token{
		Header: map[string]any{"typ": "JWT", "kid": ssoTesting.KeyId},
		Payload: map[string]any{
			"iss":           testIssuer,
			"aud":           testAudience,
			"exp":           time.Now().Add(10 * time.Minute).Unix(),
			"verified":      true,
			"email_address": ssoTesting.EmailAddress,
		},
	}
	tokenString, err := token.Encode(idTokenMethod)
	if err != nil {
		t.Fatalf("token encode: %v", err)
	}
	return tokenString
}

// The return URL a page names is held to the service's registered domain and an https scheme, and
// handed to the session manager for a sign-in by an address with no account; an endpoint that names
// no domain takes no query at all, as before.
func TestEndpoint_ReturnUrl(t *testing.T) {
	t.Parallel()

	const returnUrl = "https://login.example.com/oauth/authorize?client_id=a&state=b"

	testCases := []struct {
		name          string
		domain        string
		hosts         []string
		domains       []string
		query         string
		wantStatus    int
		wantDetail    string
		wantErrors    []any
		wantReturnUrl string
	}{
		{name: "a return URL under the domain", domain: "example.com", query: "?redirect=" + url.QueryEscape(returnUrl), wantStatus: http.StatusNoContent, wantReturnUrl: returnUrl},
		{name: "no return URL", domain: "example.com", wantStatus: http.StatusNoContent},
		{name: "an empty return URL", domain: "example.com", query: "?redirect=", wantStatus: http.StatusNoContent},
		{
			name: "a return URL under another domain", domain: "example.com", query: "?redirect=" + url.QueryEscape("https://example.org/"),
			wantStatus: http.StatusBadRequest, wantDetail: "The url hostname does not match any allowed domain.",
		},
		{
			name: "a return URL of http", domain: "example.com", query: "?redirect=" + url.QueryEscape("http://login.example.com/"),
			wantStatus: http.StatusBadRequest, wantDetail: "The url scheme is not allowed.",
		},
		{
			name: "a return URL of javascript", domain: "example.com", query: "?redirect=" + url.QueryEscape("javascript://example.com/%0aalert(1)"),
			wantStatus: http.StatusBadRequest, wantDetail: "The url scheme is not allowed.",
		},
		{name: "http on this machine", domain: "localhost", query: "?redirect=" + url.QueryEscape("http://localhost:8080/"), wantStatus: http.StatusNoContent, wantReturnUrl: "http://localhost:8080/"},
		{
			name: "another parameter", domain: "example.com", query: "?other=1", wantStatus: http.StatusBadRequest, wantDetail: "Bad query.",
			wantErrors: []any{"validation error: unknown parameter: other"},
		},
		{
			name: "no domain, and a return URL", query: "?redirect=" + url.QueryEscape(returnUrl), wantStatus: http.StatusBadRequest, wantDetail: "Bad query.",
			wantErrors: []any{"validation error: unknown parameter: redirect"},
		},
		{name: "no domain, and no query", wantStatus: http.StatusNoContent},
		// A login serving many tenants holds the return URL to its own host and the domain its
		// tenants' hosts sit under, and to nothing else of the registered domain.
		{
			name: "its own host, among hosts and domains", domain: "example.com", hosts: []string{"login.example.com"}, domains: []string{"tenants.example.com"},
			query: "?redirect=" + url.QueryEscape(returnUrl), wantStatus: http.StatusNoContent, wantReturnUrl: returnUrl,
		},
		{
			name: "a host under a domain", domain: "example.com", hosts: []string{"login.example.com"}, domains: []string{"tenants.example.com"},
			query: "?redirect=" + url.QueryEscape("https://dd.acme.tenants.example.com/"), wantStatus: http.StatusNoContent, wantReturnUrl: "https://dd.acme.tenants.example.com/",
		},
		{
			name: "a host of the registered domain they leave out", domain: "example.com", hosts: []string{"login.example.com"}, domains: []string{"tenants.example.com"},
			query: "?redirect=" + url.QueryEscape("https://status.example.com/"), wantStatus: http.StatusBadRequest, wantDetail: "The url hostname does not match any allowed domain.",
		},
		{
			name: "a host under a domain over http", domain: "example.com", hosts: []string{"login.example.com"}, domains: []string{"tenants.example.com"},
			query: "?redirect=" + url.QueryEscape("http://dd.acme.tenants.example.com/"), wantStatus: http.StatusBadRequest, wantDetail: "The url scheme is not allowed.",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			recorder, err := ssoTesting.NewUnknownAddressRecorder(sessionManager)
			if err != nil {
				t.Fatalf("%s: new unknown address recorder: %v", testCase.name, err)
			}

			var options []id_token_endpoint_config.Option
			if testCase.domain != "" {
				options = append(options, id_token_endpoint_config.WithReturnUrlDomain(testCase.domain))
			}
			if testCase.hosts != nil {
				options = append(options, id_token_endpoint_config.WithAllowedReturnUrlHosts(testCase.hosts...))
			}
			if testCase.domains != nil {
				options = append(options, id_token_endpoint_config.WithAllowedReturnUrlDomains(testCase.domains...))
			}
			testEndpoint, err := New[*ssoTesting.ProviderClaims](defaultPath, options...)
			if err != nil {
				t.Fatalf("%s: new endpoint: %v", testCase.name, err)
			}
			if err := testEndpoint.Initialize(idTokenAuthenticator, recorder.Manager, testAudience, testIssuers); err != nil {
				t.Fatalf("%s: initialize: %v", testCase.name, err)
			}

			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			args := &muxTesting.Args{
				Path:               testEndpoint.Path + testCase.query,
				Method:             testEndpoint.Method,
				Headers:            [][2]string{{"Authorization", "Bearer " + signInToken(t)}},
				ExpectedStatusCode: testCase.wantStatus,
			}
			if testCase.wantStatus == http.StatusNoContent {
				args.ExpectedHeaders = [][2]string{{ssoTesting.UnknownAddressSignInHeader, "answered"}}
			} else {
				args.ExpectedHeadersNotPresent = []string{ssoTesting.UnknownAddressSignInHeader, "Set-Cookie"}
				args.ExpectedProblemDetail = &problem_detail.Detail{Detail: testCase.wantDetail}
				if testCase.wantErrors != nil {
					args.ExpectedProblemDetail.Extension = map[string]any{"errors": testCase.wantErrors}
				}
			}
			muxTesting.TestArgs(t, args, httpServer.URL)

			recorded := recorder.Recorded()
			if testCase.wantStatus != http.StatusNoContent {
				if len(recorded) != 0 {
					t.Errorf("%s: handed %+v, want nothing", testCase.name, recorded)
				}
				return
			}
			if len(recorded) != 1 || recorded[0] == nil {
				t.Fatalf("%s: handed %+v, want one sign-in", testCase.name, recorded)
			}
			if got := recorded[0].ReturnUrl; got != testCase.wantReturnUrl {
				t.Errorf("%s: return url %q, want %q", testCase.name, got, testCase.wantReturnUrl)
			}
		})
	}
}

// Hosts or domains to hold a return URL to that no URL could match, or on an endpoint that takes no
// return URL, are refused at the start rather than refusing every sign-in or going unheeded.
func TestInitialize_AllowedReturnUrls(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		options   []id_token_endpoint_config.Option
		wantEmpty string
		wantErr   error
	}{
		{
			name:      "an empty host",
			options:   []id_token_endpoint_config.Option{id_token_endpoint_config.WithReturnUrlDomain("example.com"), id_token_endpoint_config.WithAllowedReturnUrlHosts("")},
			wantEmpty: "allowed redirect host",
		},
		{
			name:    "a domain with a port",
			options: []id_token_endpoint_config.Option{id_token_endpoint_config.WithReturnUrlDomain("example.com"), id_token_endpoint_config.WithAllowedReturnUrlDomains("tenants.example.com:443")},
			wantErr: redirect_allowance.ErrNotHostName,
		},
		{
			name:      "hosts on an endpoint that takes no return URL",
			options:   []id_token_endpoint_config.Option{id_token_endpoint_config.WithAllowedReturnUrlHosts("login.example.com")},
			wantEmpty: "return url domain",
		},
		{
			name:      "hosts asked for, none named",
			options:   []id_token_endpoint_config.Option{id_token_endpoint_config.WithReturnUrlDomain("example.com"), id_token_endpoint_config.WithAllowedReturnUrlHosts(), id_token_endpoint_config.WithAllowedReturnUrlDomains([]string{}...)},
			wantEmpty: "allowed redirect hosts",
		},
		{
			name:      "hosts asked for, none named, on an endpoint that takes no return URL",
			options:   []id_token_endpoint_config.Option{id_token_endpoint_config.WithAllowedReturnUrlHosts()},
			wantEmpty: "return url domain",
		},
		{
			name:    "a wildcard domain",
			options: []id_token_endpoint_config.Option{id_token_endpoint_config.WithReturnUrlDomain("example.com"), id_token_endpoint_config.WithAllowedReturnUrlDomains("*.tenants.example.com")},
			wantErr: redirect_allowance.ErrNotHostName,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testEndpoint, err := New[*ssoTesting.ProviderClaims](defaultPath, testCase.options...)
			if err != nil {
				t.Fatalf("%s: new endpoint: %v", testCase.name, err)
			}

			err = testEndpoint.Initialize(idTokenAuthenticator, sessionManager, testAudience, testIssuers)
			if testCase.wantErr != nil {
				if !errors.Is(err, testCase.wantErr) {
					t.Errorf("%s: %v, want %v", testCase.name, err, testCase.wantErr)
				}
				return
			}
			altshiftTestingCmp.CompareErr(t, err, empty_error.New(testCase.wantEmpty))
		})
	}
}
