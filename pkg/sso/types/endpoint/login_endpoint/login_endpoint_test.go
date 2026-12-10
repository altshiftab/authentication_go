package login_endpoint

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/altshiftab/authentication_go/pkg/database/types/oauth_flow"
	"github.com/altshiftab/authentication_go/pkg/sso/nonce"
	testing2 "github.com/altshiftab/authentication_go/pkg/sso/testing"
	"github.com/altshiftab/authentication_go/pkg/sso/types/endpoint/login_endpoint/login_endpoint_config"
	altshiftSqlTesting "github.com/altshiftab/utils_go/pkg/database/sql/testing"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	muxTesting "github.com/altshiftab/utils_go/pkg/http/mux/testing"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/adapter"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	altshiftOauth2 "github.com/altshiftab/utils_go/pkg/oauth2"
	altshiftOauth2Config "github.com/altshiftab/utils_go/pkg/oauth2/types/config"
	altshiftTestingCmp "github.com/altshiftab/utils_go/pkg/testing/cmp"
)

// Errors the tests' stand-ins fail with.
var (
	errTestCodeVerifier = errors.New("code verifier error")
	errTestState        = errors.New("state error")
)

const (
	defaultPath         = "/login"
	defaultCallbackPath = "/callback"
	defaultCodeVerifier = "test-code-verifier"
	defaultState        = "test-state"
)

var (
	oauthConfig *altshiftOauth2Config.Config
	db          *sql.DB
)

func TestMain(m *testing.M) {
	_, _, oauthConfig, _ = testing2.SetUp()

	db = altshiftSqlTesting.NewDb()

	code := m.Run()
	_ = db.Close()

	os.Exit(code)
}

func TestEndpoint(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                    string
		args                    *muxTesting.Args
		dbErr                   error
		nilDbOauthFlow          bool
		emptyDbOauthFlowId      bool
		nilDbOauthFlowExpiresAt bool
		codeVerifierErr         error
		stateErr                error
		emptyCodeVerifier       bool
		emptyState              bool
	}{
		{
			name: "success",
			args: &muxTesting.Args{
				ExpectedStatusCode:     http.StatusFound,
				ExpectedHeadersPresent: []string{"Set-Cookie", "Location"},
			},
		},
		{
			name: "db error",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			dbErr: sql.ErrConnDone,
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
			name: "empty db oauth flow id",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			emptyDbOauthFlowId: true,
		},
		{
			name: "nil db oauth flow expires at",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			nilDbOauthFlowExpiresAt: true,
		},
		{
			name: "make code verifier error",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			codeVerifierErr: errTestCodeVerifier,
		},
		{
			name: "empty code verifier",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			emptyCodeVerifier: true,
		},
		{
			name: "make state error",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			stateErr: errTestState,
		},
		{
			name: "empty state",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			emptyState: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testEndpoint, err := New(defaultPath, defaultCallbackPath)
			if err != nil {
				t.Fatalf("new endpoint: %v", err)
			}

			if err := testEndpoint.Initialize(testing2.Domain, oauthConfig, db); err != nil {
				t.Fatalf("initialize endpoint: %v", err)
			}

			testEndpoint.insertOauthFlow = func(ctx context.Context, state string, codeVerifier string, redirectUrl string, expirationDuration time.Duration, database *sql.DB) (*oauth_flow.Flow, error) {
				if testCase.dbErr != nil {
					return nil, testCase.dbErr
				}

				if testCase.nilDbOauthFlow {
					return nil, nil
				}

				var flow oauth_flow.Flow

				if !testCase.emptyDbOauthFlowId {
					flow.Id = testing2.OauthFlowId
				}

				if !testCase.nilDbOauthFlowExpiresAt {
					expiresAt := time.Now().Add(expirationDuration)
					flow.ExpiresAt = &expiresAt
				}

				return &flow, nil
			}

			testEndpoint.makeCodeVerifier = func() (string, error) {
				var codeVerifier string
				if !testCase.emptyCodeVerifier {
					codeVerifier = defaultCodeVerifier
				}
				return codeVerifier, testCase.codeVerifierErr
			}

			testEndpoint.makeState = func() (string, error) {
				var state string
				if !testCase.emptyState {
					state = defaultState
				}
				return state, testCase.stateErr
			}

			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			requestUrl, err := url.Parse(httpServer.URL + defaultPath)
			if err != nil {
				t.Fatalf("url parse: %v", err)
			}

			requestUrl.RawQuery = url.Values{"redirect": {"https://" + testing2.Domain}}.Encode()

			muxTesting.TestArgs(t, testCase.args, requestUrl.String())
		})
	}
}

// signIn serves an endpoint of the options, its stand-ins fixed, and asks it to start a sign-in that
// ends at the redirect. It is the endpoint's answer, not followed.
func signIn(t *testing.T, redirect string, options ...login_endpoint_config.Option) (int, http.Header) {
	t.Helper()

	testEndpoint, err := New(defaultPath, defaultCallbackPath, options...)
	if err != nil {
		t.Fatalf("new endpoint: %v", err)
	}

	if err := testEndpoint.Initialize(testing2.Domain, oauthConfig, db); err != nil {
		t.Fatalf("initialize endpoint: %v", err)
	}

	testEndpoint.insertOauthFlow = func(ctx context.Context, state string, codeVerifier string, redirectUrl string, expirationDuration time.Duration, database *sql.DB) (*oauth_flow.Flow, error) {
		expiresAt := time.Now().Add(expirationDuration)
		return &oauth_flow.Flow{Id: testing2.OauthFlowId, ExpiresAt: &expiresAt}, nil
	}
	testEndpoint.makeCodeVerifier = func() (string, error) { return defaultCodeVerifier, nil }
	testEndpoint.makeState = func() (string, error) { return defaultState, nil }

	mux := &muxPkg.Mux{}
	mux.Add(testEndpoint.Endpoint.Endpoint)
	httpServer := httptest.NewServer(mux)
	t.Cleanup(httpServer.Close)

	requestUrl, err := url.Parse(httpServer.URL + defaultPath)
	if err != nil {
		t.Fatalf("url parse: %v", err)
	}
	requestUrl.RawQuery = url.Values{"redirect": {redirect}}.Encode()

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, requestUrl.String(), nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}

	httpClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	response, err := httpClient.Do(request)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	if response == nil {
		t.Fatalf("nil response")
	}
	_ = response.Body.Close()

	return response.StatusCode, response.Header
}

// authorizationQuery is the query of the authorization URL an endpoint of the options sends the
// browser to.
func authorizationQuery(t *testing.T, options ...login_endpoint_config.Option) url.Values {
	t.Helper()

	status, header := signIn(t, "https://"+testing2.Domain, options...)
	if status != http.StatusFound {
		t.Fatalf("status: got %d, want %d", status, http.StatusFound)
	}

	authorizationUrl, err := url.Parse(header.Get("Location"))
	if err != nil {
		t.Fatalf("location url parse: %v", err)
	}

	return authorizationUrl.Query()
}

func TestEndpointAuthorizationUrl(t *testing.T) {
	t.Parallel()

	defaultQuery := authorizationQuery(t)
	nonceQuery := authorizationQuery(t, login_endpoint_config.WithNonce(true))

	testCases := []struct {
		name       string
		query      url.Values
		parameter  string
		want       string
		wantAbsent bool
	}{
		{name: "response type", parameter: "response_type", want: "code"},
		{name: "state", parameter: "state", want: defaultState},
		{name: "code challenge method", parameter: "code_challenge_method", want: "S256"},
		{
			name:      "code challenge",
			parameter: "code_challenge",
			want:      altshiftOauth2.S256ChallengeFromVerifier(defaultCodeVerifier),
		},
		{
			// Microsoft answers a "claims" parameter requesting "amr" with AADSTS50000, failing the
			// authorization outright, and Google ignores one. The claim is turned on where the
			// application is registered instead, so no "claims" parameter belongs in the redirect.
			name:       "no claims",
			parameter:  "claims",
			wantAbsent: true,
		},
		{
			// Google and Microsoft are asked for nothing they were not asked for before.
			name:       "no nonce, unless asked for",
			parameter:  "nonce",
			wantAbsent: true,
		},
		{
			name:      "the nonce, derived from the flow's code verifier",
			query:     nonceQuery,
			parameter: "nonce",
			want:      nonce.FromCodeVerifier(defaultCodeVerifier),
		},
		{
			name:      "the code challenge beside the nonce",
			query:     nonceQuery,
			parameter: "code_challenge",
			want:      altshiftOauth2.S256ChallengeFromVerifier(defaultCodeVerifier),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			query := testCase.query
			if query == nil {
				query = defaultQuery
			}

			if testCase.wantAbsent {
				if query.Has(testCase.parameter) {
					t.Errorf("%s: got %q, want absent", testCase.parameter, query.Get(testCase.parameter))
				}
				return
			}

			if got := query.Get(testCase.parameter); got != testCase.want {
				t.Errorf("%s: got %q, want %q", testCase.parameter, got, testCase.want)
			}
		})
	}
}

func TestInitialize(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name        string
		domain      string
		oauthConfig *altshiftOauth2Config.Config
		db          *sql.DB
		wantErr     error
	}{
		{
			name:        "valid arguments",
			domain:      testing2.Domain,
			oauthConfig: oauthConfig,
			db:          db,
		},
		{
			name:        "empty domain",
			domain:      "",
			oauthConfig: oauthConfig,
			db:          db,
			wantErr:     empty_error.New("domain"),
		},
		{
			name:        "nil oauth config",
			domain:      testing2.Domain,
			oauthConfig: nil,
			db:          db,
			wantErr:     nil_error.New("oauth config"),
		},
		{
			name:        "nil db",
			domain:      testing2.Domain,
			oauthConfig: oauthConfig,
			db:          nil,

			wantErr: nil_error.New("sql db"),
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testEndpoint, err := New(defaultPath, defaultCallbackPath)
			if err != nil {
				t.Fatalf("new endpoint: %v", err)
			}

			err = testEndpoint.Initialize(testCase.domain, testCase.oauthConfig, testCase.db)
			altshiftTestingCmp.CompareErr(t, err, testCase.wantErr)
		})
	}
}

func TestNew(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		path         string
		callbackPath string
		wantErr      bool
	}{
		{name: "success", path: defaultPath, callbackPath: defaultCallbackPath},
		{name: "empty path", path: "", callbackPath: defaultCallbackPath, wantErr: true},
		{name: "empty callback path", path: defaultPath, callbackPath: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := New(tt.path, tt.callbackPath)
			if (err != nil) != tt.wantErr {
				t.Errorf("New() err = %v, wantErr = %v", err, tt.wantErr)
			}
		})
	}
}

func TestRealRandomHelpers(t *testing.T) {
	t.Parallel()

	cv, err := makeCodeVerifier()
	if err != nil {
		t.Fatalf("makeCodeVerifier: %v", err)
	}
	if cv == "" {
		t.Errorf("makeCodeVerifier returned empty string")
	}

	state, err := makeState()
	if err != nil {
		t.Fatalf("makeState: %v", err)
	}
	if state == "" {
		t.Errorf("makeState returned empty string")
	}
}

// TODO: Implement tests
//	- New()

// TestEndpoint_RedirectScheme covers the scheme of where a sign-in is bound. The browser is sent there
// once signed in, and the host the redirect is held to can be read out of any URL written with an
// authority, so a script, an app's scheme or plain http naming the site is refused all the same. Plain
// http is taken only on this machine, where the service is itself served from localhost.
//
// Every case is run twice: through the endpoint's URL allower, and with the allower replaced by a
// parser that checks no scheme, so that the endpoint's own check is what refuses there. Either way a
// refused redirect begins no flow.
func TestEndpoint_RedirectScheme(t *testing.T) {
	t.Parallel()

	const refusal = "The redirect URL must be an https URL."

	// A parser taking the redirect as it is written, as an allower that held only the host would.
	schemelessParser := adapter.New(request_parser.New(func(request *http.Request) (*url.URL, *response_error.ResponseError) {
		parsedUrl, err := url.Parse(request.URL.Query().Get("redirect"))
		if err != nil {
			return nil, &response_error.ResponseError{ServerError: err}
		}
		return parsedUrl, nil
	}))

	testCases := []struct {
		name       string
		domain     string
		redirect   string
		wantRefuse bool
	}{
		{name: "https on the site", domain: testing2.Domain, redirect: "https://app." + testing2.Domain + "/back"},
		{name: "plain http on the site", domain: testing2.Domain, redirect: "http://app." + testing2.Domain + "/back", wantRefuse: true},
		{name: "a script naming the site", domain: testing2.Domain, redirect: "javascript://app." + testing2.Domain + "/%0aalert(1)", wantRefuse: true},
		{name: "an android intent naming the site", domain: testing2.Domain, redirect: "intent://app." + testing2.Domain + "/#Intent;scheme=https;end", wantRefuse: true},
		{name: "an app's scheme naming the site", domain: testing2.Domain, redirect: "com.example.app://app." + testing2.Domain + "/back", wantRefuse: true},
		{name: "plain http on localhost, served from localhost", domain: "localhost", redirect: "http://localhost:3000/back"},
		{name: "https on localhost, served from localhost", domain: "localhost", redirect: "https://localhost/back"},
		{name: "a script on localhost, served from localhost", domain: "localhost", redirect: "javascript://localhost/%0aalert(1)", wantRefuse: true},
	}

	for _, testCase := range testCases {
		for _, schemeless := range []bool{false, true} {
			name := testCase.name + ", through the url allower"
			if schemeless {
				name = testCase.name + ", behind a parser that checks no scheme"
			}

			t.Run(name, func(t *testing.T) {
				t.Parallel()

				testEndpoint, err := New(defaultPath, defaultCallbackPath)
				if err != nil {
					t.Fatalf("%s: new endpoint: %v", name, err)
				}

				if err := testEndpoint.Initialize(testCase.domain, oauthConfig, db); err != nil {
					t.Fatalf("%s: initialize endpoint: %v", name, err)
				}
				if schemeless {
					testEndpoint.UrlParser = schemelessParser
				}

				var inserted atomic.Int32
				testEndpoint.insertOauthFlow = func(ctx context.Context, state string, codeVerifier string, redirectUrl string, expirationDuration time.Duration, database *sql.DB) (*oauth_flow.Flow, error) {
					inserted.Add(1)
					return &oauth_flow.Flow{Id: testing2.OauthFlowId, ExpiresAt: new(time.Now().Add(expirationDuration))}, nil
				}

				mux := &muxPkg.Mux{}
				mux.Add(testEndpoint.Endpoint.Endpoint)
				httpServer := httptest.NewServer(mux)
				defer httpServer.Close()

				requestUrl, err := url.Parse(httpServer.URL + defaultPath)
				if err != nil {
					t.Fatalf("%s: url parse: %v", name, err)
				}
				requestUrl.RawQuery = url.Values{"redirect": {testCase.redirect}}.Encode()

				request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, requestUrl.String(), nil)
				if err != nil {
					t.Fatalf("%s: new request: %v", name, err)
				}
				client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				response, err := client.Do(request)
				if err != nil {
					t.Fatalf("%s: do: %v", name, err)
				}
				defer func() { _ = response.Body.Close() }()

				if !testCase.wantRefuse {
					if response.StatusCode != http.StatusFound {
						t.Errorf("%s: status %d, want %d", name, response.StatusCode, http.StatusFound)
					}
					return
				}

				if response.StatusCode != http.StatusBadRequest {
					t.Errorf("%s: status %d, want %d", name, response.StatusCode, http.StatusBadRequest)
				}
				if count := inserted.Load(); count != 0 {
					t.Errorf("%s: %d flows stored for a refused redirect", name, count)
				}
				if schemeless {
					var detail problem_detail.Detail
					if err := json.UnmarshalRead(response.Body, &detail); err != nil {
						t.Fatalf("%s: json unmarshal read (problem detail): %v", name, err)
					}
					if detail.Detail != refusal {
						t.Errorf("%s: detail %q, want %q", name, detail.Detail, refusal)
					}
				}
			})
		}
	}
}

// A login serving one tenant under a domain it shares with other tenants sends the browser on only
// to the tenant's own hosts.
func TestEndpoint_AllowedRedirectHosts(t *testing.T) {
	t.Parallel()

	tenantHosts := []login_endpoint_config.Option{
		login_endpoint_config.WithAllowedRedirectHosts("dd.acme."+testing2.Domain, "login.acme."+testing2.Domain),
	}
	centralHosts := []login_endpoint_config.Option{
		login_endpoint_config.WithAllowedRedirectHosts("login." + testing2.Domain),
		login_endpoint_config.WithAllowedRedirectDomains("tenants."+testing2.Domain, "admin."+testing2.Domain),
	}

	testCases := []struct {
		name       string
		options    []login_endpoint_config.Option
		redirect   string
		wantStatus int
	}{
		{name: "a tenant host", options: tenantHosts, redirect: "https://dd.acme." + testing2.Domain + "/orders", wantStatus: http.StatusFound},
		{name: "another tenant's host", options: tenantHosts, redirect: "https://dd.other." + testing2.Domain + "/orders", wantStatus: http.StatusBadRequest},
		{name: "the domain itself", options: tenantHosts, redirect: "https://" + testing2.Domain, wantStatus: http.StatusBadRequest},
		{name: "a host under a tenant host", options: tenantHosts, redirect: "https://x.dd.acme." + testing2.Domain, wantStatus: http.StatusBadRequest},
		{name: "another site", options: tenantHosts, redirect: "https://example.org", wantStatus: http.StatusBadRequest},
		{
			// The allower compares a URL's host lower-cased, and so the hosts too.
			name:       "a tenant host named in capitals",
			options:    []login_endpoint_config.Option{login_endpoint_config.WithAllowedRedirectHosts("DD.Acme." + testing2.Domain)},
			redirect:   "https://dd.acme." + testing2.Domain + "/orders",
			wantStatus: http.StatusFound,
		},
		{name: "without the hosts, any host of the domain", redirect: "https://dd.other." + testing2.Domain + "/orders", wantStatus: http.StatusFound},
		{name: "without the hosts, no other site", redirect: "https://example.org", wantStatus: http.StatusBadRequest},
		// A login serving many tenants names its own host and the domain their hosts sit under, and
		// leaves out whatever else the registered domain holds.
		{name: "its own host beside the domains", options: centralHosts, redirect: "https://login." + testing2.Domain + "/back", wantStatus: http.StatusFound},
		{name: "a host under a domain", options: centralHosts, redirect: "https://dd.acme.tenants." + testing2.Domain + "/orders", wantStatus: http.StatusFound},
		{name: "a domain itself", options: centralHosts, redirect: "https://admin." + testing2.Domain + "/", wantStatus: http.StatusFound},
		{name: "a host under another domain", options: centralHosts, redirect: "https://office.admin." + testing2.Domain + "/", wantStatus: http.StatusFound},
		{name: "the registered domain beside them", options: centralHosts, redirect: "https://" + testing2.Domain + "/", wantStatus: http.StatusBadRequest},
		{name: "a host the domains leave out", options: centralHosts, redirect: "https://status." + testing2.Domain + "/", wantStatus: http.StatusBadRequest},
		{name: "a host under its own host", options: centralHosts, redirect: "https://x.login." + testing2.Domain + "/", wantStatus: http.StatusBadRequest},
		{name: "a domain named in capitals", options: []login_endpoint_config.Option{login_endpoint_config.WithAllowedRedirectDomains("Tenants." + testing2.Domain)}, redirect: "https://dd.acme.tenants." + testing2.Domain + "/", wantStatus: http.StatusFound},
		{name: "a host under a domain over http", options: centralHosts, redirect: "http://dd.acme.tenants." + testing2.Domain + "/", wantStatus: http.StatusBadRequest},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if status, _ := signIn(t, testCase.redirect, testCase.options...); status != testCase.wantStatus {
				t.Errorf("status: got %d, want %d", status, testCase.wantStatus)
			}
		})
	}
}

// Hosts or domains that could never match a redirect are refused at the start, rather than refusing
// every sign-in or, named none, allowing every host of the domain.
func TestInitialize_AllowedRedirects(t *testing.T) {
	t.Parallel()

	hosts := login_endpoint_config.WithAllowedRedirectHosts
	domains := login_endpoint_config.WithAllowedRedirectDomains

	testCases := []struct {
		name      string
		option    login_endpoint_config.Option
		wantEmpty string
		wantErr   error
	}{
		{name: "an empty host", option: hosts("dd.acme."+testing2.Domain, ""), wantEmpty: "allowed redirect host"},
		// An unset setting, split into nothing.
		{name: "no host", option: hosts(), wantEmpty: "allowed redirect hosts"},
		{name: "a host with a port", option: hosts("dd.acme." + testing2.Domain + ":443"), wantErr: ErrNotHostName},
		{name: "a URL", option: hosts("https://dd.acme." + testing2.Domain), wantErr: ErrNotHostName},
		{name: "an empty domain", option: domains("tenants."+testing2.Domain, ""), wantEmpty: "allowed redirect domain"},
		{name: "no domain", option: domains(), wantEmpty: "allowed redirect hosts"},
		{name: "a domain with a port", option: domains("tenants." + testing2.Domain + ":443"), wantErr: ErrNotHostName},
		{name: "a domain written as a wildcard URL", option: domains("https://*.tenants." + testing2.Domain), wantErr: ErrNotHostName},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testEndpoint, err := New(defaultPath, defaultCallbackPath, testCase.option)
			if err != nil {
				t.Fatalf("%s: new endpoint: %v", testCase.name, err)
			}

			err = testEndpoint.Initialize(testing2.Domain, oauthConfig, db)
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
