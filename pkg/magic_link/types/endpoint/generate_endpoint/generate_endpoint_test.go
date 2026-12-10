package generate_endpoint

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"net/url"
	"strings"
	"sync"
	"testing"

	magicLinkTesting "github.com/altshiftab/authentication_go/pkg/magic_link/testing"
	"github.com/altshiftab/authentication_go/pkg/magic_link/types/endpoint/generate_endpoint/generate_endpoint_config"
	"github.com/altshiftab/authentication_go/pkg/redirect_allowance"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	muxTesting "github.com/altshiftab/utils_go/pkg/http/mux/testing"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	altshiftTestingCmp "github.com/altshiftab/utils_go/pkg/testing/cmp"
)

// Errors the tests' stand-ins fail with.
var (
	errTestMailSender = errors.New("smtp boom")
	errTestAccount    = errors.New("db boom")
)

func TestEndpoint(t *testing.T) {
	t.Parallel()

	signer := magicLinkTesting.NewSigner()
	fromAddress := magicLinkTesting.MustFromAddress()
	linkBaseUrl := magicLinkTesting.MustParseUrl(magicLinkTesting.LinkBaseUrl)

	testCases := []struct {
		name              string
		args              *muxTesting.Args
		emptyEmail        bool
		invalidEmail      bool
		invalidJson       bool
		mailSenderErr     error
		nonce             string
		expectSent        bool
		expectSentAttempt bool
		expectRecvAddr    string
		accountExists     *bool
		accountErr        error
	}{
		{
			name: "success",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusNoContent,
			},
			nonce:          magicLinkTesting.DefaultNonce,
			expectSent:     true,
			expectRecvAddr: magicLinkTesting.ValidEmail,
		},
		{
			name: "lowercases email address",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusNoContent,
				Body:               []byte(`{"email_address":"Test@Example.COM"}`),
			},
			nonce:          magicLinkTesting.DefaultNonce,
			expectSent:     true,
			expectRecvAddr: magicLinkTesting.ValidEmail,
		},
		{
			name: "empty email",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusUnprocessableEntity,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The email address is empty.",
				},
			},
			emptyEmail: true,
		},
		{
			name: "invalid email",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusUnprocessableEntity,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The email address is invalid.",
				},
			},
			invalidEmail: true,
		},
		{
			name: "malformed json",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusBadRequest,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "Invalid JSON body.",
				},
			},
			invalidJson: true,
		},
		{
			name: "mail sender error",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			mailSenderErr:     errTestMailSender,
			nonce:             magicLinkTesting.DefaultNonce,
			expectSentAttempt: true,
		},
		{
			name: "allowed redirect",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusNoContent,
				Body:               []byte(`{"email_address":"` + magicLinkTesting.ValidEmail + `","redirect":"https://app.example.com/dashboard"}`),
			},
			nonce:          magicLinkTesting.DefaultNonce,
			expectSent:     true,
			expectRecvAddr: magicLinkTesting.ValidEmail,
		},
		{
			name: "disallowed redirect",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusUnprocessableEntity,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The redirect URL hostname is not allowed.",
				},
				Body: []byte(`{"email_address":"` + magicLinkTesting.ValidEmail + `","redirect":"https://evil.com/phish"}`),
			},
		},
		{
			// A link sends whoever follows it on to the redirect, so a plain http one would send them
			// on in the clear, for anyone on the way to answer.
			name: "redirect over http",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusUnprocessableEntity,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The redirect URL must be an https URL.",
				},
				Body: []byte(`{"email_address":"` + magicLinkTesting.ValidEmail + `","redirect":"http://app.example.com/dashboard"}`),
			},
		},
		{
			name: "redirect to a script naming an allowed host",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusUnprocessableEntity,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The redirect URL must be an https URL.",
				},
				Body: []byte(`{"email_address":"` + magicLinkTesting.ValidEmail + `","redirect":"javascript://app.example.com/%0aalert(1)"}`),
			},
		},
		{
			name: "malformed redirect",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusUnprocessableEntity,
				ExpectedProblemDetail: &problem_detail.Detail{
					Detail: "The redirect URL is malformed.",
				},
				Body: []byte(`{"email_address":"` + magicLinkTesting.ValidEmail + `","redirect":":://broken"}`),
			},
		},
		{
			name: "unregistered account",
			args: &muxTesting.Args{
				ExpectedStatusCode: http.StatusNoContent,
			},
			accountExists: ptrBool(false),
		},
		{
			name: "account checker error",
			args: &muxTesting.Args{
				ExpectedStatusCode:    http.StatusInternalServerError,
				ExpectedProblemDetail: &problem_detail.Detail{},
			},
			accountErr: errTestAccount,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			fakeSender := &magicLinkTesting.FakeMailSender{Err: testCase.mailSenderErr}

			accountExists := true
			if testCase.accountExists != nil {
				accountExists = *testCase.accountExists
			}
			accountErr := testCase.accountErr

			testEndpoint := New(
				generate_endpoint_config.WithAccountChecker(
					func(_ context.Context, _ string) (bool, error) { return accountExists, accountErr },
				),
			)
			if err := testEndpoint.Initialize(fakeSender, signer, fromAddress, linkBaseUrl, magicLinkTesting.Domain); err != nil {
				t.Fatalf("initialize: %v", err)
			}

			if testCase.nonce != "" {
				nonce := testCase.nonce
				testEndpoint.makeNonce = func() string { return nonce }
			}

			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			if testCase.args.Body == nil {
				switch {
				case testCase.invalidJson:
					testCase.args.Body = []byte(`{`)
				case testCase.emptyEmail:
					testCase.args.Body = []byte(`{"email_address":""}`)
				case testCase.invalidEmail:
					testCase.args.Body = []byte(`{"email_address":"` + magicLinkTesting.InvalidEmail + `"}`)
				default:
					testCase.args.Body = []byte(`{"email_address":"` + magicLinkTesting.ValidEmail + `"}`)
				}
			}

			testCase.args.Path = testEndpoint.Path
			testCase.args.Method = testEndpoint.Method
			testCase.args.Headers = append(testCase.args.Headers, [2]string{"Content-Type", "application/json"})

			muxTesting.TestArgs(t, testCase.args, httpServer.URL)

			if testCase.expectSent {
				msg := fakeSender.Last()
				if msg == nil {
					t.Fatalf("expected message to be sent, got none")
				}

				if got := msg.From; got == nil || got.Address != fromAddress.Address {
					t.Errorf("from address: got %v, want %v", got, fromAddress)
				}

				if len(msg.To) != 1 || msg.To[0] == nil || msg.To[0].Address != testCase.expectRecvAddr {
					t.Errorf("to addresses: got %v, want [%s]", msg.To, testCase.expectRecvAddr)
				}

				body := msg.Body
				if body == nil {
					t.Fatalf("expected message body, got nil")
				}

				if !strings.Contains(string(body.Content), magicLinkTesting.LinkBaseUrl) {
					t.Errorf("body does not contain link base url: %s", string(body.Content))
				}
				if !strings.Contains(string(body.Content), "token=") {
					t.Errorf("body does not contain token query parameter: %s", string(body.Content))
				}
			} else if testCase.expectSentAttempt {
				if len(fakeSender.Messages) != 1 {
					t.Errorf("expected 1 send attempt, got %d", len(fakeSender.Messages))
				}
			} else if len(fakeSender.Messages) != 0 {
				t.Errorf("expected no messages sent, got %d", len(fakeSender.Messages))
			}
		})
	}
}

func TestEndpoint_Initialize(t *testing.T) {
	t.Parallel()

	signer := magicLinkTesting.NewSigner()
	fromAddress := magicLinkTesting.MustFromAddress()
	linkBaseUrl := magicLinkTesting.MustParseUrl(magicLinkTesting.LinkBaseUrl)

	type args struct {
		mailSender  *magicLinkTesting.FakeMailSender
		signer      any
		fromAddress *mail.Address
		linkBaseUrl *url.URL
		domain      string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "success",
			args: args{
				mailSender:  &magicLinkTesting.FakeMailSender{},
				signer:      signer,
				fromAddress: fromAddress,
				linkBaseUrl: linkBaseUrl,
				domain:      magicLinkTesting.Domain,
			},
		},
		{
			name: "nil mail sender",
			args: args{
				mailSender:  nil,
				signer:      signer,
				fromAddress: fromAddress,
				linkBaseUrl: linkBaseUrl,
				domain:      magicLinkTesting.Domain,
			},
			wantErr: true,
		},
		{
			name: "nil signer",
			args: args{
				mailSender:  &magicLinkTesting.FakeMailSender{},
				signer:      nil,
				fromAddress: fromAddress,
				linkBaseUrl: linkBaseUrl,
				domain:      magicLinkTesting.Domain,
			},
			wantErr: true,
		},
		{
			name: "nil from address",
			args: args{
				mailSender:  &magicLinkTesting.FakeMailSender{},
				signer:      signer,
				fromAddress: nil,
				linkBaseUrl: linkBaseUrl,
				domain:      magicLinkTesting.Domain,
			},
			wantErr: true,
		},
		{
			name: "nil link base url",
			args: args{
				mailSender:  &magicLinkTesting.FakeMailSender{},
				signer:      signer,
				fromAddress: fromAddress,
				linkBaseUrl: nil,
				domain:      magicLinkTesting.Domain,
			},
			wantErr: true,
		},
		{
			name: "empty domain",
			args: args{
				mailSender:  &magicLinkTesting.FakeMailSender{},
				signer:      signer,
				fromAddress: fromAddress,
				linkBaseUrl: linkBaseUrl,
				domain:      "",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			endpoint := New(
				generate_endpoint_config.WithAccountChecker(
					func(_ context.Context, _ string) (bool, error) { return true, nil },
				),
			)
			var sender = tt.args.mailSender
			var signerArg = signer
			if tt.args.signer == nil {
				signerArg = nil
			}
			err := endpoint.Initialize(sender, signerArg, tt.args.fromAddress, tt.args.linkBaseUrl, tt.args.domain)
			if (err != nil) != tt.wantErr {
				t.Errorf("Initialize() error = %v, wantErr = %v", err, tt.wantErr)
			}
		})
	}
}

func ptrBool(b bool) *bool { return &b }

// The account checker is told where the link sends them, where the request names it, so that an
// address with no account can be judged knowing which request the sign-in began at.
func TestEndpoint_AccountCheckerReturnUrl(t *testing.T) {
	t.Parallel()

	signer := magicLinkTesting.NewSigner()
	fromAddress := magicLinkTesting.MustFromAddress()
	linkBaseUrl := magicLinkTesting.MustParseUrl(magicLinkTesting.LinkBaseUrl)

	testCases := []struct {
		name     string
		body     string
		wantUrl  string
		wantSent bool
	}{
		{name: "none named", body: `{"email_address":"` + magicLinkTesting.ValidEmail + `"}`},
		{
			name:    "one named",
			body:    `{"email_address":"` + magicLinkTesting.ValidEmail + `","redirect":"https://app.` + magicLinkTesting.Domain + `/oauth/authorize?client_id=a"}`,
			wantUrl: "https://app." + magicLinkTesting.Domain + "/oauth/authorize?client_id=a",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var mutex sync.Mutex
			var told []string
			testEndpoint := New(
				generate_endpoint_config.WithAccountChecker(func(ctx context.Context, _ string) (bool, error) {
					mutex.Lock()
					defer mutex.Unlock()
					told = append(told, session_manager.ReturnUrlFromContext(ctx))
					return true, nil
				}),
			)
			if err := testEndpoint.Initialize(&magicLinkTesting.FakeMailSender{}, signer, fromAddress, linkBaseUrl, magicLinkTesting.Domain); err != nil {
				t.Fatalf("%s: initialize: %v", testCase.name, err)
			}
			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			muxTesting.TestArgs(
				t,
				&muxTesting.Args{
					Path:               testEndpoint.Path,
					Method:             testEndpoint.Method,
					Headers:            [][2]string{{"Content-Type", "application/json"}},
					Body:               []byte(testCase.body),
					ExpectedStatusCode: http.StatusNoContent,
				},
				httpServer.URL,
			)

			mutex.Lock()
			defer mutex.Unlock()
			if len(told) != 1 || told[0] != testCase.wantUrl {
				t.Errorf("%s: told %q, want %q", testCase.name, told, testCase.wantUrl)
			}
		})
	}
}

// A service that names hosts and domains holds a link's redirect to them, in place of every host of
// its registered domain, as its sign-in's start is held.
func TestEndpoint_AllowedRedirects(t *testing.T) {
	t.Parallel()

	signer := magicLinkTesting.NewSigner()
	fromAddress := magicLinkTesting.MustFromAddress()
	linkBaseUrl := magicLinkTesting.MustParseUrl(magicLinkTesting.LinkBaseUrl)

	testCases := []struct {
		name       string
		redirect   string
		wantStatus int
	}{
		{name: "its own host", redirect: "https://login." + magicLinkTesting.Domain + "/oauth/authorize?client_id=a", wantStatus: http.StatusNoContent},
		{name: "a host under a domain", redirect: "https://dd.acme.tenants." + magicLinkTesting.Domain + "/", wantStatus: http.StatusNoContent},
		{name: "a host of the registered domain they leave out", redirect: "https://status." + magicLinkTesting.Domain + "/", wantStatus: http.StatusUnprocessableEntity},
		{name: "the registered domain", redirect: "https://" + magicLinkTesting.Domain + "/", wantStatus: http.StatusUnprocessableEntity},
		{name: "a name merely ending in a domain's letters", redirect: "https://eviltenants." + magicLinkTesting.Domain + "/", wantStatus: http.StatusUnprocessableEntity},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			fakeSender := &magicLinkTesting.FakeMailSender{}
			testEndpoint := New(
				generate_endpoint_config.WithAccountChecker(func(context.Context, string) (bool, error) { return true, nil }),
				generate_endpoint_config.WithAllowedRedirectHosts("login."+magicLinkTesting.Domain),
				generate_endpoint_config.WithAllowedRedirectDomains("tenants."+magicLinkTesting.Domain),
			)
			if err := testEndpoint.Initialize(fakeSender, signer, fromAddress, linkBaseUrl, magicLinkTesting.Domain); err != nil {
				t.Fatalf("%s: initialize: %v", testCase.name, err)
			}
			mux := &muxPkg.Mux{}
			mux.Add(testEndpoint.Endpoint.Endpoint)
			httpServer := httptest.NewServer(mux)
			defer httpServer.Close()

			body, err := json.Marshal(map[string]string{"email_address": magicLinkTesting.ValidEmail, "redirect": testCase.redirect})
			if err != nil {
				t.Fatalf("%s: json marshal: %v", testCase.name, err)
			}
			args := &muxTesting.Args{
				Path:               testEndpoint.Path,
				Method:             testEndpoint.Method,
				Headers:            [][2]string{{"Content-Type", "application/json"}},
				Body:               body,
				ExpectedStatusCode: testCase.wantStatus,
			}
			if testCase.wantStatus != http.StatusNoContent {
				args.ExpectedProblemDetail = &problem_detail.Detail{Detail: "The redirect URL hostname is not allowed."}
			}
			muxTesting.TestArgs(t, args, httpServer.URL)

			if sent := len(fakeSender.Messages) != 0; sent != (testCase.wantStatus == http.StatusNoContent) {
				t.Errorf("%s: sent %d messages", testCase.name, len(fakeSender.Messages))
			}
		})
	}
}

// Hosts or domains no redirect could match are refused at the start rather than refusing every link.
func TestEndpoint_Initialize_AllowedRedirects(t *testing.T) {
	t.Parallel()

	hosts := generate_endpoint_config.WithAllowedRedirectHosts
	domains := generate_endpoint_config.WithAllowedRedirectDomains

	testCases := []struct {
		name      string
		options   []generate_endpoint_config.Option
		wantEmpty string
		wantErr   error
	}{
		{name: "a host with a port", options: []generate_endpoint_config.Option{hosts("login.example.com:443")}, wantErr: redirect_allowance.ErrNotHostName},
		{name: "a domain written as a URL", options: []generate_endpoint_config.Option{domains("https://tenants.example.com")}, wantErr: redirect_allowance.ErrNotHostName},
		{name: "a wildcard domain", options: []generate_endpoint_config.Option{domains("*.tenants.example.com")}, wantErr: redirect_allowance.ErrNotHostName},
		// An unset setting, split into nothing.
		{name: "no host", options: []generate_endpoint_config.Option{hosts()}, wantEmpty: "allowed redirect hosts"},
		{name: "no host or domain", options: []generate_endpoint_config.Option{hosts(), domains()}, wantEmpty: "allowed redirect hosts"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			options := append([]generate_endpoint_config.Option{
				generate_endpoint_config.WithAccountChecker(func(context.Context, string) (bool, error) { return true, nil }),
			}, testCase.options...)
			testEndpoint := New(options...)
			err := testEndpoint.Initialize(&magicLinkTesting.FakeMailSender{}, magicLinkTesting.NewSigner(), magicLinkTesting.MustFromAddress(), magicLinkTesting.MustParseUrl(magicLinkTesting.LinkBaseUrl), magicLinkTesting.Domain)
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
