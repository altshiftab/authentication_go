package end_endpoint

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"

	loginTesting "github.com/altshiftab/authentication_go/pkg/session/testing"
	"github.com/altshiftab/authentication_go/pkg/session/types/authorizer_request_parser"
	"github.com/altshiftab/authentication_go/pkg/session/types/endpoint/end_endpoint/end_endpoint_config"
	altshiftCryptoInterfaces "github.com/altshiftab/utils_go/pkg/crypto/interfaces"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	muxTesting "github.com/altshiftab/utils_go/pkg/http/mux/testing"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_loader"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/body_loader/body_setting"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint/initialization_endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/adapter"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/cors_configurator"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/query_extractor"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	altshiftTestingCmp "github.com/altshiftab/utils_go/pkg/testing/cmp"
)

// Errors the tests' stand-ins fail with.
var (
	errTestDb = errors.New("db error")
)

var defaultSessionCookieString string
var defaultAuthorizationRequestParser *authorizer_request_parser.Parser

var db *sql.DB
var method altshiftCryptoInterfaces.Method

func TestMain(m *testing.M) {
	defaultAuthorizationRequestParser, method, db = loginTesting.SetUp()
	defaultSessionCookieString = loginTesting.MakeStandardCookie(loginTesting.AuthenticationId, method)

	code := m.Run()
	if db != nil {
		_ = db.Close()
	}

	os.Exit(code)
}

func TestEndpoint(t *testing.T) {
	t.Parallel()

	emptyAuthenticationIdToken := loginTesting.MakeStandardCookie("", method)
	corsConfigurator := &cors_configurator.Configurator{}

	testCases := []struct {
		name  string
		args  *muxTesting.Args
		dbErr error
	}{
		{
			name: "authenticated happy path",
			args: &muxTesting.Args{
				Headers: [][2]string{
					{"Cookie", defaultSessionCookieString},
				},
				ExpectedStatusCode: http.StatusNoContent,
				ExpectedHeaders: [][2]string{
					{"Clear-Site-Data", "\"cookies\""},
				},
			},
		},
		{
			name: "authenticated with db error",
			args: &muxTesting.Args{
				Headers: [][2]string{
					{"Cookie", defaultSessionCookieString},
				},
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			dbErr: errTestDb,
		},
		{
			name: "authenticated with empty authentication id",
			args: &muxTesting.Args{
				Headers: [][2]string{
					{"Cookie", emptyAuthenticationIdToken},
				},
				ExpectedStatusCode: http.StatusBadRequest,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "Missing authentication id in the session token.",
				},
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testEndpoint := New()
			if err := testEndpoint.Initialize(defaultAuthorizationRequestParser, corsConfigurator, db); err != nil {
				t.Fatalf("test endpoint initialize: %v", err)
			}

			testEndpoint.updateAuthenticationWithEnded = func(ctx context.Context, authenticationId string, db *sql.DB) error {
				return testCase.dbErr
			}

			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			testCase.args.Path = testEndpoint.Path
			testCase.args.Method = testEndpoint.Method

			muxTesting.TestArgs(t, testCase.args, httpServer.URL)
		})
	}
}

func TestEndpoint_Initialize(t *testing.T) {
	t.Parallel()

	corsConfigurator := &cors_configurator.Configurator{}

	type args struct {
		authorizerRequestParser *authorizer_request_parser.Parser
		db                      *sql.DB
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "empty authorizer request parser",
			args: args{
				authorizerRequestParser: nil,
				db:                      db,
			},
			wantErr: true,
		},
		{
			name: "empty db",
			args: args{
				authorizerRequestParser: &authorizer_request_parser.Parser{},
				db:                      nil,
			},
			wantErr: true,
		},
		{
			name: "success",
			args: args{
				authorizerRequestParser: &authorizer_request_parser.Parser{},
				db:                      db,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := New().Initialize(tt.args.authorizerRequestParser, corsConfigurator, tt.args.db); (err != nil) != tt.wantErr {
				t.Errorf("Initialize() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestNew(t *testing.T) {
	t.Parallel()

	opts := []altshiftTestingCmp.Option{
		altshiftTestingCmp.IgnoreFields(
			Endpoint{},
			"updateAuthenticationWithEnded",
		),
		altshiftTestingCmp.EquateComparable(adapter.Adapter[struct{}]{}),
	}

	type args struct {
		options []end_endpoint_config.Option
	}
	tests := []struct {
		name string
		args args
		want *Endpoint
	}{
		{
			name: "success, default args",
			want: &Endpoint{
				Endpoint: &initialization_endpoint.Endpoint{
					Endpoint: &endpoint.Endpoint{
						Path:       end_endpoint_config.DefaultPath,
						Method:     http.MethodPost,
						UrlParser:  adapter.New(query_extractor.Empty),
						BodyLoader: &body_loader.Loader{Setting: body_setting.Forbidden},
					},
				},
			},
		},
		{
			name: "success, args",
			args: args{
				[]end_endpoint_config.Option{end_endpoint_config.WithPath("/test")},
			},
			want: &Endpoint{
				Endpoint: &initialization_endpoint.Endpoint{
					Endpoint: &endpoint.Endpoint{
						Path:       "/test",
						Method:     http.MethodPost,
						UrlParser:  adapter.New(query_extractor.Empty),
						BodyLoader: &body_loader.Loader{Setting: body_setting.Forbidden},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := New(tt.args.options...)
			if diff := altshiftTestingCmp.Diff(tt.want, got, opts...); diff != "" {
				t.Errorf("endpoint mismatch (-expected +got):\n%s", diff)
			}
		})
	}
}

// TestEndpoint_ClearingHeaders covers the headers the end endpoint drops the session with: those it
// is given, a session manager's own-cookie expiry, in place of clearing every cookie of the site.
func TestEndpoint_ClearingHeaders(t *testing.T) {
	t.Parallel()

	const expiredCookie = "tenant_session=; Path=/; Domain=acme.example.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax"

	testCases := []struct {
		name            string
		clearingHeaders []*muxResponse.HeaderEntry
		wantHeader      [2]string
		wantInitErr     bool
	}{
		{name: "by default", wantHeader: [2]string{"Clear-Site-Data", `"cookies"`}},
		{
			name:            "its own cookie",
			clearingHeaders: []*muxResponse.HeaderEntry{{Name: "Set-Cookie", Value: expiredCookie}},
			wantHeader:      [2]string{"Set-Cookie", expiredCookie},
		},
		{name: "a nil header", clearingHeaders: []*muxResponse.HeaderEntry{nil}, wantInitErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			testEndpoint := New()
			testEndpoint.ClearingHeaders = testCase.clearingHeaders
			err := testEndpoint.Initialize(defaultAuthorizationRequestParser, &cors_configurator.Configurator{}, db)
			if testCase.wantInitErr {
				if err == nil {
					t.Fatalf("%s: initialized", testCase.name)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: initialize: %v", testCase.name, err)
			}
			testEndpoint.updateAuthenticationWithEnded = func(context.Context, string, *sql.DB) error { return nil }

			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			request, err := http.NewRequestWithContext(t.Context(), testEndpoint.Method, httpServer.URL+testEndpoint.Path, nil)
			if err != nil {
				t.Fatalf("%s: new request: %v", testCase.name, err)
			}
			request.Header.Set("Cookie", defaultSessionCookieString)
			httpResponse, err := http.DefaultClient.Do(request)
			if err != nil {
				t.Fatalf("%s: do: %v", testCase.name, err)
			}
			defer httpResponse.Body.Close()

			if httpResponse.StatusCode != http.StatusNoContent {
				t.Fatalf("%s: status %d", testCase.name, httpResponse.StatusCode)
			}
			if got := httpResponse.Header.Values(testCase.wantHeader[0]); !slices.Contains(got, testCase.wantHeader[1]) {
				t.Errorf("%s: %s %q, want %q", testCase.name, testCase.wantHeader[0], got, testCase.wantHeader[1])
			}
			if testCase.clearingHeaders != nil && httpResponse.Header.Get("Clear-Site-Data") != "" {
				t.Errorf("%s: the site's cookies are cleared as well", testCase.name)
			}
		})
	}
}
