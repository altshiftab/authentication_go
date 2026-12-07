package authorize_endpoint

import (
	"context"
	"net/http"
	"testing"

	"github.com/altshiftab/authentication_go/pkg/oauth"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/client"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/client_resolver"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/memory_store"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_token"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
)

// The flow is tested end to end in the oauth package; what is here is the endpoint's own setup.
func TestEndpoint_Initialize(t *testing.T) {
	t.Parallel()

	authorizer := request_parser.New(func(*http.Request) (*session_token.Token, *response_error.ResponseError) { return nil, nil })
	resources := []*oauth.Resource{{Url: "https://vocab.example.test/mcp", Scopes: []string{"vocab"}}}
	clients := client_resolver.New(nil, nil)
	store := memory_store.New()

	testCases := []struct {
		name       string
		authorizer request_parser.RequestParser[*session_token.Token]
		issuer     string
		clients    ClientResolver
		store      oauth.Store
		resources  []*oauth.Resource
		identities oauth.IdentityStore
		subjects   SubjectResolver
		wantErr    bool
	}{
		{name: "complete", authorizer: authorizer, issuer: "https://i", clients: clients, store: store, resources: resources},
		{name: "no authorizer", issuer: "https://i", clients: clients, store: store, resources: resources, wantErr: true},
		{name: "no issuer", authorizer: authorizer, clients: clients, store: store, resources: resources, wantErr: true},
		{name: "no clients", authorizer: authorizer, issuer: "https://i", store: store, resources: resources, wantErr: true},
		{name: "no store", authorizer: authorizer, issuer: "https://i", clients: clients, resources: resources, wantErr: true},
		{name: "no resources", authorizer: authorizer, issuer: "https://i", clients: clients, store: store, wantErr: true},
		// A server of identities alone.
		{name: "no resources, but identities", authorizer: authorizer, issuer: "https://i", clients: clients, store: store, identities: store},
		// The resolver answers some identity requests; the sessions answer the rest.
		{name: "subjects and identities", authorizer: authorizer, issuer: "https://i", clients: clients, store: store, identities: store, subjects: noSubjects{}},
		{name: "subjects without identities", authorizer: authorizer, issuer: "https://i", clients: clients, store: store, resources: resources, subjects: noSubjects{}, wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			endpoint := New()
			if testCase.identities != nil {
				endpoint.Identities = testCase.identities
			}
			if testCase.subjects != nil {
				endpoint.Subjects = testCase.subjects
			}
			err := endpoint.Initialize(testCase.authorizer, testCase.issuer, testCase.clients, testCase.store, testCase.resources)
			if (err != nil) != testCase.wantErr {
				t.Errorf("%s: err %v, want an error %t", testCase.name, err, testCase.wantErr)
			}
			if err == nil && (!endpoint.Initialized || endpoint.AuthenticationParser == nil || endpoint.DecisionPath != DefaultDecisionPath) {
				t.Errorf("%s: endpoint %+v", testCase.name, endpoint)
			}
		})
	}
}

// noSubjects is a resolver that knows of no one.
type noSubjects struct{}

func (noSubjects) Subject(context.Context, *http.Request, *client.Client, *UrlInput) (*Subject, error) {
	return nil, nil
}

func TestSkipsConsent(t *testing.T) {
	t.Parallel()

	const login = "https://login.acme.example.test/callback"

	testCases := []struct {
		name        string
		client      *client.Client
		redirectUri string
		want        bool
	}{
		{name: "a client that skips it, at https", client: &client.Client{SkipConsent: true}, redirectUri: login, want: true},
		{name: "a client that does not", client: &client.Client{}, redirectUri: login},
		// Whatever it says of itself, which is nothing anyone vouches for.
		{name: "a client that registered itself", client: &client.Client{SkipConsent: true, SelfRegistered: true}, redirectUri: login},
		// Any program on the machine could be listening there.
		{name: "at a loopback address", client: &client.Client{SkipConsent: true}, redirectUri: "http://127.0.0.1:8080/callback"},
		{name: "at localhost", client: &client.Client{SkipConsent: true}, redirectUri: "http://localhost:8080/callback"},
		// Any app could claim the scheme.
		{name: "at an app's scheme", client: &client.Client{SkipConsent: true}, redirectUri: "se.example.acme:/callback"},
		{name: "at plain http", client: &client.Client{SkipConsent: true}, redirectUri: "http://login.acme.example.test/callback"},
		{name: "at https with no host", client: &client.Client{SkipConsent: true}, redirectUri: "https:/callback"},
		{name: "at no address", client: &client.Client{SkipConsent: true}},
		{name: "at an address not understood", client: &client.Client{SkipConsent: true}, redirectUri: "https://login.acme.example.test/%zz"},
		{name: "no client", redirectUri: login},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := skipsConsent(testCase.client, testCase.redirectUri); got != testCase.want {
				t.Errorf("%s: got %v, want %v", testCase.name, got, testCase.want)
			}
		})
	}
}

// The state and nonce of the request, and the Location that carries a code to a client not asked
// about, are kept out of the log.
func TestEndpoint_Masks(t *testing.T) {
	t.Parallel()

	endpoint := New()

	urlParams := endpoint.MaskedUrlParams()
	if len(urlParams) != 1 || urlParams[0] == nil || urlParams[0].Path != DefaultPath || urlParams[0].Query != "state&nonce" {
		t.Errorf("masked url params %+v", urlParams)
	}
	headers := endpoint.MaskedHeaders()
	if len(headers) != 1 || headers[0].Url == nil || headers[0].Url.Path != DefaultPath || len(headers[0].Headers) != 1 || headers[0].Headers[0] != "Location" {
		t.Errorf("masked headers %+v", headers)
	}
	if bodyFields, err := endpoint.MaskedBodyFields(); err != nil || bodyFields != nil {
		t.Errorf("masked body fields %+v, %v", bodyFields, err)
	}
}
