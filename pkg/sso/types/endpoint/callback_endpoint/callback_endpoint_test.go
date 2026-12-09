package callback_endpoint

import (
	"context"
	"database/sql"
	"errors"
	"github.com/altshiftab/authentication_go/pkg/sso/types/endpoint/callback_endpoint/callback_endpoint_config"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/altshiftab/authentication_go/pkg/database/types/oauth_flow"
	"github.com/altshiftab/authentication_go/pkg/session/types/authentication_method"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager/session_manager_config"
	ssoErrors "github.com/altshiftab/authentication_go/pkg/sso/errors"
	"github.com/altshiftab/authentication_go/pkg/sso/errors/oauth_error"
	testing2 "github.com/altshiftab/authentication_go/pkg/sso/testing"
	"github.com/altshiftab/authentication_go/pkg/sso/types/provider_claims"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	muxTesting "github.com/altshiftab/utils_go/pkg/http/mux/testing"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail/problem_detail_config"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/authenticator"
	altshiftOauth2Config "github.com/altshiftab/utils_go/pkg/oauth2/types/config"
)

const (
	defaultPath = "/callback"
	testOrigin  = "https://login.example.test"
)

var sessionManager *session_manager.Manager
var idTokenAuthenticator *authenticator.AuthenticatorWithKeyHandler
var oauthConfig *altshiftOauth2Config.Config

func TestMain(m *testing.M) {
	sessionManager, idTokenAuthenticator, oauthConfig, _ = testing2.SetUp()

	code := m.Run()
	_ = sessionManager.Db.Close()

	os.Exit(code)
}

func TestEndpoint(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                   string
		args                   *muxTesting.Args
		providerError          bool
		oauthError             bool
		skipIdToken            bool
		invalidIdToken         bool
		skipCallbackCookie     bool
		emptyCallbackCookie    bool
		dbErr                  error
		noDbOauthFlow          bool
		nilDbOauthFlow         bool
		expiredOauthFlow       bool
		stateMismatch          bool
		unverifiedEmailAddress bool
		emptyEmailAddress      bool
	}{
		{
			name: "success",
			args: &muxTesting.Args{
				ExpectedStatusCode:     http.StatusSeeOther,
				ExpectedHeaders:        [][2]string{{"Location", testing2.RedirectUrl}},
				ExpectedHeadersPresent: []string{"Set-Cookie", "Secure-Session-Registration"},
			},
		},
		{
			name: "no callback cookie",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusBadRequest,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "No callback cookie.",
				},
			},
			skipCallbackCookie: true,
		},
		{
			name: "empty callback cookie",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusBadRequest,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "Empty callback cookie.",
				},
			},
			emptyCallbackCookie: true,
		},
		{
			name: "no db oauth flow",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusBadRequest,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "No OAuth flow matches the callback cookie value.",
				},
			},
			noDbOauthFlow: true,
		},
		{
			name: "nil db oauth flow",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			nilDbOauthFlow: true,
		},
		{
			name: "db error",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			dbErr: errStoreFailure,
		},
		{
			name: "expired oauth flow",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusBadRequest,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The OAuth flow has expired.",
				},
			},
			expiredOauthFlow: true,
		},
		{
			name: "state mismatch",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusBadRequest,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The OAuth flow state and url state do not match.",
				},
			},
			stateMismatch: true,
		},
		{
			name: "provider error (user declined)",
			args: &muxTesting.Args{
				ExpectedStatusCode:     http.StatusSeeOther,
				ExpectedHeaders:        [][2]string{{"Location", testOrigin + categoryProblemPaths[oauth_error.CategoryCancelled]}},
				ExpectedHeadersPresent: []string{"Set-Cookie"},
			},
			providerError: true,
		},
		{
			name: "oauth error",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			oauthError: true,
		},
		{
			name: "skip id token",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			skipIdToken: true,
		},
		{
			name: "invalid id token",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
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

			testEndpoint, err := New[*testing2.ProviderClaims](defaultPath)
			if err != nil {
				t.Fatalf("new endpoint: %v", err)
			}

			if err := testEndpoint.Initialize(testOrigin, oauthConfig, idTokenAuthenticator, sessionManager); err != nil {
				t.Fatalf("test endpoint initialize: %v", err)
			}

			testEndpoint.popOauthFlow = func(ctx context.Context, id string, database *sql.DB) (*oauth_flow.Flow, error) {
				if id != testing2.OauthFlowId {
					t.Fatalf("expected oauth flow id to match: got %s, want %s", id, testing2.OauthFlowId)
				}

				if testCase.dbErr != nil {
					return nil, testCase.dbErr
				}

				if testCase.noDbOauthFlow {
					return nil, sql.ErrNoRows
				}

				if testCase.nilDbOauthFlow {
					return nil, nil
				}

				flow := &oauth_flow.Flow{Id: testing2.OauthFlowId, RedirectUrl: testing2.RedirectUrl}

				if testCase.expiredOauthFlow {
					expiresAt := time.Now().Add(-1 * time.Hour)
					flow.ExpiresAt = &expiresAt
				} else {
					expiresAt := time.Now().Add(time.Hour)
					flow.ExpiresAt = &expiresAt
				}

				if testCase.stateMismatch {
					flow.State = "invalid_state"
				} else {
					flow.State = testing2.State
				}

				return flow, nil
			}

			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			var caseCode string
			if testCase.oauthError {
				caseCode = testing2.OauthErrorCode
			} else if testCase.skipIdToken {
				caseCode = testing2.OauthSkipIdTokenCode
			} else if testCase.invalidIdToken {
				caseCode = testing2.OauthInvalidIdTokenCode
			} else if testCase.unverifiedEmailAddress {
				caseCode = testing2.OauthUnverifiedEmailAddressCode
			} else if testCase.emptyEmailAddress {
				caseCode = testing2.OauthEmptyEmailAddressCode
			} else {
				caseCode = testing2.OauthCode
			}

			if !testCase.skipCallbackCookie {
				callbackCookie := http.Cookie{Name: testEndpoint.CallbackCookieName} //nolint:gosec // G124: a request cookie; its attributes are never sent.
				if !testCase.emptyCallbackCookie {
					callbackCookie.Value = testing2.OauthFlowId
				}

				testCase.args.Headers = append(
					testCase.args.Headers,
					[2]string{"Cookie", callbackCookie.String()},
				)
			}

			if testCase.providerError {
				testCase.args.Path = testEndpoint.Path + "?state=" + testing2.State +
					"&error=access_denied&error_subcode=cancel"
			} else {
				testCase.args.Path = testEndpoint.Path + "?state=" + testing2.State + "&code=" + caseCode
			}
			testCase.args.Method = testEndpoint.Method

			muxTesting.TestArgs(t, testCase.args, httpServer.URL)
		})
	}
}

// runSignIn completes a sign-in through a callback endpoint built with the options, the provider
// answering the code, and checks the answer against the args.
func runSignIn(t *testing.T, code string, args *muxTesting.Args, options ...callback_endpoint_config.Option) {
	t.Helper()

	runSignInAs[*testing2.ProviderClaims](t, code, args, options...)
}

// runSignInAs is runSignIn with the ID token read as claims of type T.
func runSignInAs[T provider_claims.ProviderClaims](t *testing.T, code string, args *muxTesting.Args, options ...callback_endpoint_config.Option) {
	t.Helper()

	runSignInWith[T](t, oauthConfig, testing2.CodeVerifier, code, args, options...)
}

// runSignInWith is runSignInAs as the client the config describes, through a flow of the code
// verifier.
func runSignInWith[T provider_claims.ProviderClaims](
	t *testing.T,
	clientConfig *altshiftOauth2Config.Config,
	codeVerifier string,
	code string,
	args *muxTesting.Args,
	options ...callback_endpoint_config.Option,
) {
	t.Helper()

	runSignInThrough[T](t, sessionManager, clientConfig, codeVerifier, code, args, options...)
}

// runSignInThrough is runSignInWith minting the session through the manager.
func runSignInThrough[T provider_claims.ProviderClaims](
	t *testing.T,
	manager *session_manager.Manager,
	clientConfig *altshiftOauth2Config.Config,
	codeVerifier string,
	code string,
	args *muxTesting.Args,
	options ...callback_endpoint_config.Option,
) {
	t.Helper()

	testEndpoint, err := New[T](defaultPath, options...)
	if err != nil {
		t.Fatalf("new endpoint: %v", err)
	}

	if err := testEndpoint.Initialize(testOrigin, clientConfig, idTokenAuthenticator, manager); err != nil {
		t.Fatalf("test endpoint initialize: %v", err)
	}

	testEndpoint.popOauthFlow = func(_ context.Context, _ string, _ *sql.DB) (*oauth_flow.Flow, error) {
		expiresAt := time.Now().Add(time.Hour)
		return &oauth_flow.Flow{
			Id:           testing2.OauthFlowId,
			RedirectUrl:  testing2.RedirectUrl,
			State:        testing2.State,
			CodeVerifier: codeVerifier,
			ExpiresAt:    &expiresAt,
		}, nil
	}

	mux := &muxPkg.Mux{}
	mux.Add(testEndpoint.Endpoint.Endpoint)
	httpServer := httptest.NewServer(mux)
	defer httpServer.Close()

	callbackCookie := http.Cookie{Name: testEndpoint.CallbackCookieName, Value: testing2.OauthFlowId} //nolint:gosec // G124: a request cookie; its attributes are never sent.
	args.Headers = append(args.Headers, [2]string{"Cookie", callbackCookie.String()})
	args.Path = testEndpoint.Path + "?state=" + testing2.State + "&code=" + code
	args.Method = testEndpoint.Method

	muxTesting.TestArgs(t, args, httpServer.URL)
}

// TestEndpoint_RequireStrongAuthentication covers refusing a sign-in whose method the identity
// provider does not state was strong enough. A provider says nothing about its methods unless
// asked, and may say nothing even then, so an absent statement is treated as unproven.
func TestEndpoint_RequireStrongAuthentication(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		code string
		args *muxTesting.Args
	}{
		{
			name: "strong method stated",
			code: testing2.OauthStrongAuthenticationCode,
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusSeeOther,
				ExpectedHeaders:    [][2]string{{"Location", testing2.RedirectUrl}},
			},
		},
		{
			name: "no strong method stated",
			code: testing2.OauthCode,
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusForbidden,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The identity provider did not state that a strong enough authentication method was used.",
				},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			runSignIn(t, testCase.code, testCase.args, callback_endpoint_config.WithRequireStrongAuthentication(true))
		})
	}
}

// TestEndpoint_RequireEmailDomainOwnerVerified covers refusing an account whose organization has
// not verified the domain of its address: the claim saying so, and the claim left out, which is
// unproven. Off, the requirement admits both.
func TestEndpoint_RequireEmailDomainOwnerVerified(t *testing.T) {
	t.Parallel()

	admitted := func() *muxTesting.Args {
		return &muxTesting.Args{
			ExpectedStatusCode: http.StatusSeeOther,
			ExpectedHeaders:    [][2]string{{"Location", testing2.RedirectUrl}},
		}
	}
	refused := func() *muxTesting.Args {
		return &muxTesting.Args{
			ExpectedStatusCode: http.StatusForbidden,
			ExpectedProblemDetail: &problem_detail.Detail{
				Detail: "The organization the account belongs to has not verified the domain of its email address.",
			},
		}
	}

	testCases := []struct {
		name     string
		code     string
		required bool
		args     *muxTesting.Args
	}{
		{name: "verified", code: testing2.OauthStrongAuthenticationCode, required: true, args: admitted()},
		{name: "not verified", code: testing2.OauthUnverifiedEmailDomainCode, required: true, args: refused()},
		{name: "not said", code: testing2.OauthCode, required: true, args: refused()},
		{name: "unreadable", code: testing2.OauthUnreadableEmailDomainCode, required: true, args: refused()},
		{name: "not verified, not required", code: testing2.OauthUnverifiedEmailDomainCode, args: admitted()},
		{name: "not said, not required", code: testing2.OauthCode, args: admitted()},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			runSignIn(t, testCase.code, testCase.args, callback_endpoint_config.WithRequireEmailDomainOwnerVerified(testCase.required))
		})
	}

	// Claims that say nothing of the domain, as Google's do not, cannot be held to it: the
	// requirement is refused when the endpoint is made, rather than enforced nowhere.
	t.Run("claims that do not say", func(t *testing.T) {
		t.Parallel()

		_, err := New[*claimsSilentOnDomain](defaultPath, callback_endpoint_config.WithRequireEmailDomainOwnerVerified(true))
		if !errors.Is(err, ssoErrors.ErrEmailDomainOwnerNotSaid) {
			t.Errorf("new: got %v, want %v", err, ssoErrors.ErrEmailDomainOwnerNotSaid)
		}
		runSignInAs[*claimsSilentOnDomain](t, testing2.OauthCode, admitted())
	})
}

// claimsSilentOnDomain is the test claims without a word on the email domain's verification, as a
// Google ID token has none.
type claimsSilentOnDomain struct {
	EmailAddress string   `json:"email_address"`
	Verified     bool     `json:"verified"`
	Amr          []string `json:"amr,omitzero"`
	Organization string   `json:"organization,omitzero"`
	Sub          string   `json:"sub,omitzero"`
}

func (c *claimsSilentOnDomain) Subject() string {
	return c.Sub
}

func (c *claimsSilentOnDomain) OrganizationIdentifier() string {
	return c.Organization
}

func (c *claimsSilentOnDomain) AuthenticationContext() *provider_claims.AuthenticationContext {
	return &provider_claims.AuthenticationContext{MethodReferences: c.Amr}
}

func (c *claimsSilentOnDomain) VerifiedEmailAddress() (string, error) {
	if !c.Verified {
		return "", ssoErrors.ErrForbiddenUser
	}
	return c.EmailAddress, nil
}

// TestEndpoint_RequireOrganization covers refusing accounts that belong to no organization, which
// is how consumer accounts are kept out: they carry no organization identifier at all.
func TestEndpoint_RequireOrganization(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		code string
		args *muxTesting.Args
	}{
		{
			name: "belongs to an organization",
			code: testing2.OauthOrganizationCode,
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusSeeOther,
				ExpectedHeaders:    [][2]string{{"Location", testing2.RedirectUrl}},
			},
		},
		{
			name: "belongs to no organization",
			code: testing2.OauthCode,
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusForbidden,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The account does not belong to an organization.",
				},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			runSignIn(t, testCase.code, testCase.args, callback_endpoint_config.WithRequireOrganization(true))
		})
	}
}

// TestEndpoint_AllowedOrganizations covers restricting sign-in to named organizations. An account
// with no organization is never on the list, so this excludes personal accounts as well.
func TestEndpoint_AllowedOrganizations(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                 string
		code                 string
		allowedOrganizations []string
		args                 *muxTesting.Args
	}{
		{
			name:                 "listed organization",
			code:                 testing2.OauthOrganizationCode,
			allowedOrganizations: []string{"other-organization", testing2.Organization},
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusSeeOther,
				ExpectedHeaders:    [][2]string{{"Location", testing2.RedirectUrl}},
			},
		},
		{
			name:                 "unlisted organization",
			code:                 testing2.OauthOrganizationCode,
			allowedOrganizations: []string{"other-organization"},
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusForbidden,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The account does not belong to an organization that is allowed to sign in.",
				},
			},
		},
		{
			name:                 "no organization",
			code:                 testing2.OauthCode,
			allowedOrganizations: []string{testing2.Organization},
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusForbidden,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The account does not belong to an organization that is allowed to sign in.",
				},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			runSignIn(t, testCase.code, testCase.args, callback_endpoint_config.WithAllowedOrganizations(testCase.allowedOrganizations))
		})
	}
}

// TestEndpoint_Nonce covers holding an ID token to the nonce of the flow it was redeemed for, which
// is derived from the flow's code verifier. A token with a nonce is held to it whether or not one is
// required; one without is refused only where one is.
func TestEndpoint_Nonce(t *testing.T) {
	t.Parallel()

	admitted := func() *muxTesting.Args {
		return &muxTesting.Args{
			ExpectedStatusCode: http.StatusSeeOther,
			ExpectedHeaders:    [][2]string{{"Location", testing2.RedirectUrl}},
		}
	}
	refused := func() *muxTesting.Args {
		return &muxTesting.Args{
			ExpectedStatusCode: http.StatusBadRequest,
			ExpectedProblemDetail: &problem_detail.Detail{
				Detail: "The id token was not issued for this sign-in.",
			},
		}
	}

	testCases := []struct {
		name         string
		code         string
		required     bool
		codeVerifier string
		args         *muxTesting.Args
	}{
		{name: "the flow's", code: testing2.OauthNonceCode, required: true, args: admitted()},
		{name: "the flow's, not required", code: testing2.OauthNonceCode, args: admitted()},
		{name: "another sign-in's", code: testing2.OauthForeignNonceCode, required: true, args: refused()},
		{name: "another sign-in's, not required", code: testing2.OauthForeignNonceCode, args: refused()},
		{name: "not a string", code: testing2.OauthUnreadableNonceCode, args: refused()},
		{name: "none", code: testing2.OauthCode, required: true, args: refused()},
		{name: "none, not required", code: testing2.OauthCode, args: admitted()},
		{
			name:         "a flow of no code verifier",
			code:         testing2.OauthNonceCode,
			codeVerifier: "none",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			codeVerifier := testing2.CodeVerifier
			if testCase.codeVerifier == "none" {
				codeVerifier = ""
			}

			runSignInWith[*testing2.ProviderClaims](
				t,
				oauthConfig,
				codeVerifier,
				testCase.code,
				testCase.args,
				callback_endpoint_config.WithRequireNonce(testCase.required),
			)
		})
	}
}

// TestEndpoint_Issuers covers holding an ID token to the issuers given, to the client id as its
// audience and to its expiry. Without issuers none of them is checked, as before.
func TestEndpoint_Issuers(t *testing.T) {
	t.Parallel()

	admitted := func() *muxTesting.Args {
		return &muxTesting.Args{
			ExpectedStatusCode: http.StatusSeeOther,
			ExpectedHeaders:    [][2]string{{"Location", testing2.RedirectUrl}},
		}
	}
	refused := func() *muxTesting.Args {
		return &muxTesting.Args{
			ExpectedStatusCode: http.StatusBadRequest,
			ExpectedProblemDetail: &problem_detail.Detail{
				Detail: "Invalid id token.",
			},
		}
	}

	otherClientConfig := clientConfigOf(t, "other-client")

	testCases := []struct {
		name         string
		code         string
		issuers      []string
		clientConfig *altshiftOauth2Config.Config
		args         *muxTesting.Args
	}{
		{name: "the provider's", code: testing2.OauthCode, issuers: []string{testing2.ProviderIssuer}, args: admitted()},
		{
			name:    "one of several",
			code:    testing2.OauthCode,
			issuers: []string{"https://login.example.org", testing2.ProviderIssuer},
			args:    admitted(),
		},
		{name: "another issuer", code: testing2.OauthCode, issuers: []string{"https://login.example.org"}, args: refused()},
		{
			name:         "another client's token",
			code:         testing2.OauthCode,
			issuers:      []string{testing2.ProviderIssuer},
			clientConfig: otherClientConfig,
			args:         refused(),
		},
		{name: "expired", code: testing2.OauthExpiredIdTokenCode, issuers: []string{testing2.ProviderIssuer}, args: refused()},
		{name: "expired, no issuers", code: testing2.OauthExpiredIdTokenCode, args: admitted()},
		{name: "another client's token, no issuers", code: testing2.OauthCode, clientConfig: otherClientConfig, args: admitted()},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			clientConfig := testCase.clientConfig
			if clientConfig == nil {
				clientConfig = oauthConfig
			}

			var options []callback_endpoint_config.Option
			if testCase.issuers != nil {
				options = append(options, callback_endpoint_config.WithIssuers(testCase.issuers...))
			}

			runSignInWith[*testing2.ProviderClaims](t, clientConfig, testing2.CodeVerifier, testCase.code, testCase.args, options...)
		})
	}
}

// TestEndpoint_OidcIssuer covers the issuer and the nonce held together, as an OpenID provider's
// client sets them: a token is refused for either one missing or wrong.
func TestEndpoint_OidcIssuer(t *testing.T) {
	t.Parallel()

	refused := func(detail string) *muxTesting.Args {
		return &muxTesting.Args{
			ExpectedStatusCode:    http.StatusBadRequest,
			ExpectedProblemDetail: &problem_detail.Detail{Detail: detail},
		}
	}
	const notThisSignIn = "The id token was not issued for this sign-in."
	const invalidIdToken = "Invalid id token."

	testCases := []struct {
		name         string
		code         string
		issuer       string
		clientConfig *altshiftOauth2Config.Config
		args         *muxTesting.Args
	}{
		{
			name:   "the provider's, with the flow's nonce",
			code:   testing2.OauthNonceCode,
			issuer: testing2.ProviderIssuer,
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusSeeOther,
				ExpectedHeaders:    [][2]string{{"Location", testing2.RedirectUrl}},
			},
		},
		{name: "no nonce", code: testing2.OauthCode, issuer: testing2.ProviderIssuer, args: refused(notThisSignIn)},
		{name: "another sign-in's nonce", code: testing2.OauthForeignNonceCode, issuer: testing2.ProviderIssuer, args: refused(notThisSignIn)},
		{name: "another issuer", code: testing2.OauthNonceCode, issuer: "https://login.example.org", args: refused(invalidIdToken)},
		{
			name:         "another client's token",
			code:         testing2.OauthNonceCode,
			issuer:       testing2.ProviderIssuer,
			clientConfig: clientConfigOf(t, "other-client"),
			args:         refused(invalidIdToken),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			clientConfig := testCase.clientConfig
			if clientConfig == nil {
				clientConfig = oauthConfig
			}

			runSignInWith[*testing2.ProviderClaims](
				t,
				clientConfig,
				testing2.CodeVerifier,
				testCase.code,
				testCase.args,
				callback_endpoint_config.WithOidcIssuer(testCase.issuer),
			)
		})
	}
}

// TestEndpoint_InitializeIssuers covers refusing, when the endpoint is made ready, issuers it could
// not hold a token to: an empty one, and a client of no id to hold the audience to.
func TestEndpoint_InitializeIssuers(t *testing.T) {
	t.Parallel()

	noClientIdConfig := clientConfigOf(t, "")

	testCases := []struct {
		name         string
		issuers      []string
		clientConfig *altshiftOauth2Config.Config
		// oidc gives the one issuer through WithOidcIssuer rather than WithIssuers.
		oidc bool
		// wantEmpty is the field of the empty error expected, and none for no error.
		wantEmpty string
	}{
		{name: "an issuer", issuers: []string{testing2.ProviderIssuer}},
		{name: "an empty issuer", issuers: []string{testing2.ProviderIssuer, ""}, wantEmpty: "issuer"},
		{name: "an oidc issuer", issuers: []string{testing2.ProviderIssuer}, oidc: true},
		{name: "an empty oidc issuer", issuers: []string{""}, oidc: true, wantEmpty: "issuer"},
		{
			name:         "a client of no id",
			issuers:      []string{testing2.ProviderIssuer},
			clientConfig: noClientIdConfig,
			wantEmpty:    "oauth config client id",
		},
		{name: "a client of no id, no issuers", clientConfig: noClientIdConfig},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			clientConfig := testCase.clientConfig
			if clientConfig == nil {
				clientConfig = oauthConfig
			}

			var options []callback_endpoint_config.Option
			switch {
			case testCase.oidc:
				options = append(options, callback_endpoint_config.WithOidcIssuer(testCase.issuers[0]))
			case testCase.issuers != nil:
				options = append(options, callback_endpoint_config.WithIssuers(testCase.issuers...))
			}

			testEndpoint, err := New[*testing2.ProviderClaims](defaultPath, options...)
			if err != nil {
				t.Fatalf("new endpoint: %v", err)
			}

			err = testEndpoint.Initialize(testOrigin, clientConfig, idTokenAuthenticator, sessionManager)
			if testCase.wantEmpty == "" {
				if err != nil {
					t.Errorf("initialize: %v", err)
				}
				return
			}
			emptyError, ok := errors.AsType[*empty_error.Error](err)
			if !ok || emptyError.Field != testCase.wantEmpty {
				t.Errorf("initialize: got %v, want empty %s", err, testCase.wantEmpty)
			}
		})
	}
}

// clientConfigOf is the OAuth config SetUp returned, for the client of the id.
func clientConfigOf(t *testing.T, clientId string) *altshiftOauth2Config.Config {
	t.Helper()

	if oauthConfig == nil {
		t.Fatal("oauth config: nil")
	}

	clientConfig := *oauthConfig
	clientConfig.ClientID = clientId

	return &clientConfig
}

// The methods the provider stated reach what a session manager recording the details records,
// after the service's own.
func TestEndpoint_RecordsProviderMethods(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		code        string
		wantMethods []string
	}{
		{name: "stated", code: testing2.OauthStrongAuthenticationCode, wantMethods: []string{authentication_method.Sso, "pwd", "mfa"}},
		{name: "not stated", code: testing2.OauthCode, wantMethods: []string{authentication_method.Sso}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			recorder, err := testing2.NewRecorder(sessionManager)
			if err != nil {
				t.Fatalf("%s: new recorder: %v", testCase.name, err)
			}

			runSignInThrough[*testing2.ProviderClaims](
				t,
				recorder.Manager,
				oauthConfig,
				testing2.CodeVerifier,
				testCase.code,
				&muxTesting.Args{ExpectedStatusCode: http.StatusSeeOther, ExpectedHeaders: [][2]string{{"Location", testing2.RedirectUrl}}},
			)

			recorded := recorder.Recorded()
			if len(recorded) != 1 || recorded[0] == nil || recorded[0].EmailAddress != testing2.EmailAddress ||
				!slices.Equal(recorded[0].MethodReferences, testCase.wantMethods) {
				t.Errorf("%s: recorded %+v, want %s and %q", testCase.name, recorded, testing2.EmailAddress, testCase.wantMethods)
			}
		})
	}
}

// errSentOn is a hook's refusal of an address it sends on elsewhere.
var errSentOn = errors.New("sent on elsewhere")

// A sign-in the session manager's hook refuses for an address with no account is answered with the
// refusal, never sent where the flow was going: a refusal with a Location of its own is a redirect
// there, through the mux, and one without is the problem it is. Either clears the callback cookie,
// the flow being spent.
func TestEndpoint_UnknownAddressRefusal(t *testing.T) {
	t.Parallel()

	const elsewhere = "https://elsewhere.example.test/?redirect=" + testing2.RedirectUrl
	const notAMember = "Not a member."

	clearedCallbackCookie := (&http.Cookie{
		Name:     callback_endpoint_config.DefaultCallbackCookieName,
		Path:     defaultPath,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}).String()

	testCases := []struct {
		name    string
		refusal func() *response_error.ResponseError
		args    *muxTesting.Args
	}{
		{
			name: "a refusal that sends the browser on",
			refusal: func() *response_error.ResponseError {
				return &response_error.ResponseError{
					ClientError:   errSentOn,
					ProblemDetail: problem_detail.New(http.StatusForbidden),
					Headers:       []*muxResponse.HeaderEntry{{Name: "Location", Value: elsewhere}},
				}
			},
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusSeeOther,
				ExpectedHeaders:    [][2]string{{"Location", elsewhere}, {"Set-Cookie", clearedCallbackCookie}},
				ExpectedBody:       []byte(muxTesting.ExpectedBodyNonEmpty),
			},
		},
		{
			name: "a refusal",
			refusal: func() *response_error.ResponseError {
				return &response_error.ResponseError{
					ClientError:   errSentOn,
					ProblemDetail: problem_detail.New(http.StatusForbidden, problem_detail_config.WithDetail(notAMember)),
				}
			},
			args: &muxTesting.Args{
				ExpectedStatusCode:        http.StatusForbidden,
				ExpectedHeaders:           [][2]string{{"Set-Cookie", clearedCallbackCookie}},
				ExpectedHeadersNotPresent: []string{"Location"},
				ExpectedProblemDetail:     &problem_detail.Detail{Detail: notAMember},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			manager, err := testing2.NewUnknownAddressManager(
				sessionManager,
				func(context.Context, *session_manager_config.SignIn) (*muxResponse.Response, *response_error.ResponseError) {
					return nil, testCase.refusal()
				},
			)
			if err != nil {
				t.Fatalf("%s: new unknown address manager: %v", testCase.name, err)
			}

			runSignInThrough[*testing2.ProviderClaims](t, manager, oauthConfig, testing2.CodeVerifier, testing2.OauthCode, testCase.args)
		})
	}
}

// A sign-in by an address with no account, answered by the service rather than refused, is handed the
// address the flow sends the user back to, and the response is sent on there as a session's is.
func TestEndpoint_UnknownAddressSignIn(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		code        string
		wantMethods []string
	}{
		{name: "methods stated", code: testing2.OauthStrongAuthenticationCode, wantMethods: []string{authentication_method.Sso, "pwd", "mfa"}},
		{name: "none stated", code: testing2.OauthCode, wantMethods: []string{authentication_method.Sso}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			recorder, err := testing2.NewUnknownAddressRecorder(sessionManager)
			if err != nil {
				t.Fatalf("%s: new unknown address recorder: %v", testCase.name, err)
			}

			runSignInThrough[*testing2.ProviderClaims](
				t,
				recorder.Manager,
				oauthConfig,
				testing2.CodeVerifier,
				testCase.code,
				&muxTesting.Args{
					ExpectedStatusCode:     http.StatusSeeOther,
					ExpectedHeaders:        [][2]string{{"Location", testing2.RedirectUrl}, {testing2.UnknownAddressSignInHeader, "answered"}},
					ExpectedHeadersPresent: []string{"Set-Cookie"},
				},
			)

			recorded := recorder.Recorded()
			if len(recorded) != 1 || recorded[0] == nil {
				t.Fatalf("%s: handed %+v, want one sign-in", testCase.name, recorded)
			}
			signIn := recorded[0]
			if signIn.Method != authentication_method.Sso || signIn.EmailAddress != testing2.EmailAddress || signIn.ReturnUrl != testing2.RedirectUrl ||
				len(signIn.IdTokenHash) == 0 || !slices.Equal(signIn.MethodReferences, testCase.wantMethods) {
				t.Errorf("%s: handed %+v", testCase.name, signIn)
			}
		})
	}
}

// The cleared cookie goes on the refusal where there is one, which is what the mux answers, and on
// the response otherwise; once, and without writing into a refusal's headers in place.
func TestWithClearedCookie(t *testing.T) {
	t.Parallel()

	cleared := &http.Cookie{Name: "callback_id", Path: defaultPath, MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	clearing := &muxResponse.HeaderEntry{Name: setCookieHeaderName, Value: cleared.String()}
	location := &muxResponse.HeaderEntry{Name: locationHeaderName, Value: "https://elsewhere.example.test/"}

	// Headers with room to spare, as a hook keeping them for every refusal could hand over.
	shared := make([]*muxResponse.HeaderEntry, 1, 4)
	shared[0] = location

	testCases := []struct {
		name                string
		response            *muxResponse.Response
		responseError       *response_error.ResponseError
		cleared             *http.Cookie
		wantResponseHeaders []*muxResponse.HeaderEntry
		wantErrorHeaders    []*muxResponse.HeaderEntry
	}{
		{name: "neither", cleared: cleared},
		{
			name:                "a response",
			response:            &muxResponse.Response{Headers: []*muxResponse.HeaderEntry{location}},
			cleared:             cleared,
			wantResponseHeaders: []*muxResponse.HeaderEntry{location, clearing},
		},
		{
			name:                "a response clearing it already",
			response:            &muxResponse.Response{Headers: []*muxResponse.HeaderEntry{clearing}},
			cleared:             cleared,
			wantResponseHeaders: []*muxResponse.HeaderEntry{clearing},
		},
		{
			name:             "a refusal",
			responseError:    &response_error.ResponseError{Headers: shared},
			cleared:          cleared,
			wantErrorHeaders: []*muxResponse.HeaderEntry{location, clearing},
		},
		{
			name:             "a refusal clearing it already",
			responseError:    &response_error.ResponseError{Headers: []*muxResponse.HeaderEntry{nil, clearing}},
			cleared:          cleared,
			wantErrorHeaders: []*muxResponse.HeaderEntry{nil, clearing},
		},
		{
			name:                "a refusal beside a response",
			response:            &muxResponse.Response{},
			responseError:       &response_error.ResponseError{},
			cleared:             cleared,
			wantResponseHeaders: nil,
			wantErrorHeaders:    []*muxResponse.HeaderEntry{clearing},
		},
		{
			name:                "no cookie to clear",
			response:            &muxResponse.Response{Headers: []*muxResponse.HeaderEntry{location}},
			wantResponseHeaders: []*muxResponse.HeaderEntry{location},
		},
	}

	// Checked once every case has run: the cases run in parallel, after this function returns.
	t.Cleanup(func() {
		if spare := shared[:2]; spare[1] != nil {
			t.Errorf("the shared headers were written into: %v", spare)
		}
	})

	sameHeaders := func(got []*muxResponse.HeaderEntry, want []*muxResponse.HeaderEntry) bool {
		return slices.EqualFunc(got, want, func(a *muxResponse.HeaderEntry, b *muxResponse.HeaderEntry) bool {
			return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
		})
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			response, responseError := withClearedCookie(testCase.response, testCase.responseError, testCase.cleared)
			if response != testCase.response || responseError != testCase.responseError {
				t.Fatalf("%s: another answer returned", testCase.name)
			}
			if response != nil && !sameHeaders(response.Headers, testCase.wantResponseHeaders) {
				t.Errorf("%s: response headers %v, want %v", testCase.name, response.Headers, testCase.wantResponseHeaders)
			}
			if responseError != nil && !sameHeaders(responseError.Headers, testCase.wantErrorHeaders) {
				t.Errorf("%s: refusal headers %v, want %v", testCase.name, responseError.Headers, testCase.wantErrorHeaders)
			}
		})
	}
}
