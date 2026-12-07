package authorize_endpoint

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/altshiftab/authentication_go/pkg/log_options"
	"github.com/altshiftab/authentication_go/pkg/log_options/log_options_testing"
	"github.com/altshiftab/authentication_go/pkg/oauth"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/client"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/client_resolver"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/memory_store"
	"github.com/altshiftab/authentication_go/pkg/pkce"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_token"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
)

//nolint:paralleltest // Swaps the global slog default; running it in parallel would race.
func TestAuditEvents(t *testing.T) {
	endpoint := New(log_options.WithEventAttrs(slog.String("dataset", "service.audit")))

	lines, err := log_options_testing.Capture(func() {
		_, _ = endpoint.refusedPage(context.Background(), "The application is not known.", "unknown_client")
	})
	if err != nil {
		t.Fatalf("capture: %v", err)
	}

	want := map[string]any{"category": []any{"authentication"}, "type": []any{"start"}, "action": "oauth_authorization", "outcome": "failure", "dataset": "service.audit"}
	if events := log_options_testing.Events(lines, "oauth_authorization"); len(events) != 1 || !reflect.DeepEqual(events[0], want) {
		t.Errorf("got events %v, want one %v", events, want)
	}
}

/*
 * A client the user is not asked about is authorized all the same, and the log is where that is
 * on record: one line, a success, naming the user, the client and what it was given -- a resource,
 * or who the user is -- and saying that no one was asked.
 */
//nolint:paralleltest // Swaps the global slog default; running it in parallel would race.
func TestSkippedConsentAuditEvent(t *testing.T) {
	const (
		accountId        = "an-account"
		authenticationId = "an-authentication"
		clientId         = "https://login.acme.example.test"
		redirectUri      = "https://login.acme.example.test/callback"
		resourceUrl      = "https://vocab.example.test/mcp"
	)

	testCases := []struct {
		name      string
		scope     string
		wantOauth map[string]any
	}{
		{
			name:      "access to a resource",
			wantOauth: map[string]any{"client_id": clientId, "resource": resourceUrl, "scope": "vocab", "consent_skipped": true},
		},
		{
			name:      "who the user is",
			scope:     "openid email",
			wantOauth: map[string]any{"client_id": clientId, "scope": "openid email", "identity": true, "consent_skipped": true},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			authorizer := request_parser.New(func(*http.Request) (*session_token.Token, *response_error.ResponseError) {
				return &session_token.Token{SubjectId: accountId, AuthenticationId: authenticationId}, nil
			})
			clients := client_resolver.New(nil, nil, &client.Client{Id: clientId, Name: "Acme's login", RedirectUris: []string{redirectUri}, SkipConsent: true, Identity: true})
			resources := []*oauth.Resource{{Url: resourceUrl, Name: "Vocab", Scopes: []string{"vocab"}}}
			store := memory_store.New(accountId)
			store.AddAuthentication(accountId, authenticationId, &oauth.Authentication{
				EmailAddress: "member@example.com", AccountEmailAddress: "member@example.com", MethodReferences: []string{"ext"}, AuthenticatedAt: time.Now(),
			})

			endpoint := New(log_options.WithEventAttrs(slog.String("dataset", "service.audit")))
			endpoint.Identities = store
			if err := endpoint.Initialize(authorizer, "https://issuer.example.com", clients, store, resources); err != nil {
				t.Fatalf("%s: initialize: %v", testCase.name, err)
			}
			server := httptest.NewServer(muxPkg.New(endpoint.Endpoint.Endpoint))
			defer server.Close()

			query := url.Values{
				"response_type": {"code"}, "client_id": {clientId}, "redirect_uri": {redirectUri}, "state": {"a-state"},
				"code_challenge": {pkce.ChallengeS256("a-code-verifier-of-at-least-forty-three-characters-xyz")}, "code_challenge_method": {"S256"},
			}
			if testCase.scope != "" {
				query.Set("scope", testCase.scope)
			}

			var status int
			var location string
			lines, err := log_options_testing.Capture(func() {
				request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+DefaultPath+"?"+query.Encode(), nil)
				if err != nil {
					t.Errorf("new request: %v", err)
					return
				}
				httpClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				response, err := httpClient.Do(request)
				if err != nil || response == nil {
					t.Errorf("do: %v", err)
					return
				}
				_ = response.Body.Close()
				status, location = response.StatusCode, response.Header.Get("Location")
			})
			if err != nil {
				t.Fatalf("%s: capture: %v", testCase.name, err)
			}

			if parsed, err := url.Parse(location); status != http.StatusSeeOther || err != nil || parsed.Query().Get("code") == "" {
				t.Fatalf("%s: got %d to %q, want the client sent a code", testCase.name, status, location)
			}

			wantEvent := map[string]any{"category": []any{"authentication"}, "type": []any{"start"}, "action": "oauth_authorization", "outcome": "success", "dataset": "service.audit"}
			if events := log_options_testing.Events(lines, "oauth_authorization"); len(events) != 1 || !reflect.DeepEqual(events[0], wantEvent) {
				t.Fatalf("%s: got events %v, want one %v", testCase.name, events, wantEvent)
			}

			for _, line := range lines {
				if event, _ := line["event"].(map[string]any); event["action"] != "oauth_authorization" {
					continue
				}
				if user, _ := line["user"].(map[string]any); user["id"] != accountId {
					t.Errorf("%s: got user %v, want id %q", testCase.name, line["user"], accountId)
				}
				if !reflect.DeepEqual(line["oauth"], testCase.wantOauth) {
					t.Errorf("%s: got oauth %v, want %v", testCase.name, line["oauth"], testCase.wantOauth)
				}
			}
		})
	}
}
