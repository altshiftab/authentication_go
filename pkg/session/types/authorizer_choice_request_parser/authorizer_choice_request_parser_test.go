package authorizer_choice_request_parser

import (
	"crypto/ed25519"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/altshiftab/authentication_go/pkg/session/types/authorizer_request_parser"
	"github.com/altshiftab/authentication_go/pkg/session/types/authorizer_request_parser/authorizer_request_parser_config"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_token"
	altshiftCryptoEddsa "github.com/altshiftab/utils_go/pkg/crypto/eddsa"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/token_cookie_extractor"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/token_cookie_extractor/token_cookie_extractor_config"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claim_strings"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claims/registered_claims"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claims/session_claims"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/numeric_date"
)

var errStoreDown = errors.New("replay store down")

const (
	tenantIssuer     = "https://login.acme.example.com"
	tenantAudience   = "acme.example.com"
	tenantCookieName = "tenant_session"
	tenantId         = "acme"

	staffIssuer     = "https://login.example.com"
	staffAudience   = "example.com"
	staffCookieName = "session"
	staffRole       = "admin"
)

func newSigner(t *testing.T) *altshiftCryptoEddsa.Method {
	t.Helper()

	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519 generate key: %v", err)
	}

	return &altshiftCryptoEddsa.Method{PrivateKey: privateKey, PublicKey: publicKey}
}

type session struct {
	signer         *altshiftCryptoEddsa.Method
	issuer         string
	audience       string
	tenantId       string
	roles          []string
	expiresIn      time.Duration
	authentication string
}

func (s *session) mint(t *testing.T) string {
	t.Helper()

	now := time.Now()
	expiresIn := s.expiresIn
	if expiresIn == 0 {
		expiresIn = time.Hour
	}

	claims := &session_claims.Claims{
		Claims: registered_claims.Claims{
			Id:        s.authentication + ":session-id",
			Issuer:    s.issuer,
			Subject:   "account-id:user@example.com",
			Audience:  claim_strings.ClaimStrings{s.audience},
			ExpiresAt: numeric_date.New(now.Add(expiresIn)),
			NotBefore: numeric_date.New(now.Add(-time.Hour)),
			IssuedAt:  numeric_date.New(now.Add(-time.Hour)),
		},
		AuthenticationMethods: []string{"ext"},
		AuthenticatedAt:       numeric_date.New(now.Add(-time.Hour)),
		Roles:                 s.roles,
	}
	if s.tenantId != "" {
		claims.AuthorizedParty = s.tenantId + ":Tenant"
	}

	token, err := session_token.Parse(claims)
	if err != nil {
		t.Fatalf("session token parse: %v", err)
	}
	if token == nil {
		t.Fatal("session token parse: no token")
	}

	encoded, err := token.Encode(s.signer)
	if err != nil {
		t.Fatalf("session token encode: %v", err)
	}

	return encoded
}

func status(responseError *response_error.ResponseError) int {
	if responseError == nil || responseError.ProblemDetail == nil {
		return 0
	}
	return responseError.ProblemDetail.Status
}

// A service of one tenant: its tenant's own sessions first, under a cookie of their own, then
// Intil staff's.
func TestParser_Parse_TenantService(t *testing.T) {
	t.Parallel()

	tenantSigner := newSigner(t)
	staffSigner := newSigner(t)

	tenantAuthorizer, err := authorizer_request_parser.New(
		tenantSigner,
		tenantIssuer,
		tenantAudience,
		authorizer_request_parser_config.WithTokenExtractor(
			token_cookie_extractor.New(token_cookie_extractor_config.WithName(tenantCookieName)),
		),
		authorizer_request_parser_config.WithAllowedTenantId(tenantId),
	)
	if err != nil {
		t.Fatalf("authorizer request parser new (tenant): %v", err)
	}

	staffAuthorizer, err := authorizer_request_parser.New(
		staffSigner,
		staffIssuer,
		staffAudience,
		authorizer_request_parser_config.WithAllowedRoles(staffRole),
	)
	if err != nil {
		t.Fatalf("authorizer request parser new (staff): %v", err)
	}

	parser, err := New(tenantAuthorizer, staffAuthorizer)
	if err != nil {
		t.Fatalf("new: %v", err)
	}

	tenantSession := &session{signer: tenantSigner, issuer: tenantIssuer, audience: tenantAudience, tenantId: tenantId, roles: []string{"dd"}, authentication: "tenant-authentication"}
	staffSession := &session{signer: staffSigner, issuer: staffIssuer, audience: staffAudience, roles: []string{staffRole}, authentication: "staff-authentication"}

	testCases := []struct {
		name    string
		cookies map[string]*session
		// wantIssuer is the admitted token's issuer; empty for a refusal of wantStatus.
		wantIssuer string
		wantStatus int
	}{
		{
			name:       "a tenant session",
			cookies:    map[string]*session{tenantCookieName: tenantSession},
			wantIssuer: tenantIssuer,
		},
		{
			name:       "a staff session",
			cookies:    map[string]*session{staffCookieName: staffSession},
			wantIssuer: staffIssuer,
		},
		{
			name:       "both, the first decides",
			cookies:    map[string]*session{tenantCookieName: tenantSession, staffCookieName: staffSession},
			wantIssuer: tenantIssuer,
		},
		{
			name: "an expired tenant session and a staff session",
			cookies: map[string]*session{
				tenantCookieName: {signer: tenantSigner, issuer: tenantIssuer, audience: tenantAudience, tenantId: tenantId, roles: []string{"dd"}, expiresIn: -time.Minute, authentication: "tenant-authentication"},
				staffCookieName:  staffSession,
			},
			wantIssuer: staffIssuer,
		},
		{
			name:       "neither",
			wantStatus: http.StatusUnauthorized,
		},
		{
			// A central session without the staff role -- a tenant member signed in centrally, not
			// yet at the tenant's login -- is the tenant source's 401, which a browser is sent to
			// sign in by, not the staff source's 403.
			name: "no tenant session and a central session without the role",
			cookies: map[string]*session{
				staffCookieName: {signer: staffSigner, issuer: staffIssuer, audience: staffAudience, roles: []string{"dd"}, authentication: "staff-authentication"},
			},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "a session of another tenant",
			cookies: map[string]*session{
				tenantCookieName: {signer: tenantSigner, issuer: tenantIssuer, audience: tenantAudience, tenantId: "other", roles: []string{"dd"}, authentication: "tenant-authentication"},
			},
			wantStatus: http.StatusForbidden,
		},
		{
			// The staff key's token under the tenant cookie's name is neither source's: the tenant
			// source does not hold the staff key, and the staff source does not read that cookie.
			name:       "a staff session under the tenant cookie's name",
			cookies:    map[string]*session{tenantCookieName: staffSession},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "a tenant session under the staff cookie's name",
			cookies:    map[string]*session{staffCookieName: tenantSession},
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			for name, cookieSession := range testCase.cookies {
				request.Header.Add("Cookie", name+"="+cookieSession.mint(t))
			}

			token, responseError := parser.Parse(request)
			if testCase.wantIssuer != "" {
				if responseError != nil {
					t.Fatalf("refused: %+v", responseError)
				}
				if token == nil || token.Claims == nil || token.Claims.Issuer != testCase.wantIssuer {
					t.Fatalf("got %+v, want a token of %q", token, testCase.wantIssuer)
				}
				return
			}

			if token != nil {
				t.Fatalf("admitted %+v", token)
			}
			if got := status(responseError); got != testCase.wantStatus {
				t.Errorf("status: got %d, want %d (%+v)", got, testCase.wantStatus, responseError)
			}
		})
	}
}

func source(token *session_token.Token, responseError *response_error.ResponseError) request_parser.RequestParser[*session_token.Token] {
	return request_parser.RequestParserFunction[*session_token.Token](
		func(*http.Request) (*session_token.Token, *response_error.ResponseError) {
			return token, responseError
		},
	)
}

func refusal(statusCode int, challenges ...string) *response_error.ResponseError {
	responseError := &response_error.ResponseError{ProblemDetail: problem_detail.New(statusCode)}
	for _, challenge := range challenges {
		responseError.Headers = append(responseError.Headers, &muxResponse.HeaderEntry{Name: "WWW-Authenticate", Value: challenge})
	}
	return responseError
}

func challenges(responseError *response_error.ResponseError) []string {
	var values []string
	if responseError == nil {
		return values
	}
	for _, header := range responseError.Headers {
		if strings.EqualFold(header.Name, "WWW-Authenticate") {
			values = append(values, header.Value)
		}
	}
	return values
}

// What a request none admits is answered with, whatever the sources are.
func TestParser_Parse_Refusals(t *testing.T) {
	t.Parallel()

	admitted := &session_token.Token{SubjectId: "account-id"}
	failure := &response_error.ResponseError{ServerError: errStoreDown}

	testCases := []struct {
		name           string
		sources        []request_parser.RequestParser[*session_token.Token]
		wantToken      bool
		wantFailure    bool
		wantStatus     int
		wantChallenges []string
	}{
		{
			name:      "a failure, then an admission",
			sources:   []request_parser.RequestParser[*session_token.Token]{source(nil, failure), source(admitted, nil)},
			wantToken: true,
		},
		{
			// The request was not judged by the source that failed, so it is not refused on what
			// the others say of it.
			name:        "a refusal, then a failure",
			sources:     []request_parser.RequestParser[*session_token.Token]{source(nil, refusal(http.StatusUnauthorized)), source(nil, failure)},
			wantFailure: true,
		},
		{
			name: "the other 401s' challenges",
			sources: []request_parser.RequestParser[*session_token.Token]{
				source(nil, refusal(http.StatusUnauthorized)),
				source(nil, refusal(http.StatusUnauthorized, `Bearer error="invalid_token"`)),
				source(nil, refusal(http.StatusUnauthorized, `DPoP algs="ES256"`, `Bearer error="invalid_token"`)),
			},
			wantStatus:     http.StatusUnauthorized,
			wantChallenges: []string{`Bearer error="invalid_token"`, `DPoP algs="ES256"`},
		},
		{
			name: "no challenges added to a 403",
			sources: []request_parser.RequestParser[*session_token.Token]{
				source(nil, refusal(http.StatusForbidden)),
				source(nil, refusal(http.StatusUnauthorized, `Bearer error="invalid_token"`)),
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name: "none from a later 403",
			sources: []request_parser.RequestParser[*session_token.Token]{
				source(nil, refusal(http.StatusUnauthorized, `Bearer realm="first"`)),
				source(nil, refusal(http.StatusForbidden, `Bearer error="insufficient_scope"`)),
			},
			wantStatus:     http.StatusUnauthorized,
			wantChallenges: []string{`Bearer realm="first"`},
		},
		{
			name:        "an admission of no token",
			sources:     []request_parser.RequestParser[*session_token.Token]{source(nil, nil)},
			wantFailure: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			parser, err := New(testCase.sources...)
			if err != nil {
				t.Fatalf("new: %v", err)
			}

			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}

			_, firstRefusal := testCase.sources[0].Parse(request)
			firstChallenges := slices.Clone(challenges(firstRefusal))

			token, responseError := parser.Parse(request)
			switch {
			case testCase.wantToken:
				if responseError != nil || token != admitted {
					t.Fatalf("got %+v and %+v, want the admitted token", token, responseError)
				}
			case testCase.wantFailure:
				if responseError == nil || responseError.ServerError == nil {
					t.Fatalf("got %+v, want a failure", responseError)
				}
			default:
				if got := status(responseError); got != testCase.wantStatus {
					t.Fatalf("status: got %d, want %d", got, testCase.wantStatus)
				}
				if got := challenges(responseError); !slices.Equal(got, testCase.wantChallenges) {
					t.Errorf("challenges: got %q, want %q", got, testCase.wantChallenges)
				}
				// The first source's own refusal is left as it was.
				if _, firstRefusal := testCase.sources[0].Parse(request); !slices.Equal(challenges(firstRefusal), firstChallenges) {
					got := challenges(firstRefusal)
					t.Errorf("the first source's refusal was changed: %q, was %q", got, firstChallenges)
				}
			}
		})
	}
}

func TestNew(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		sources []request_parser.RequestParser[*session_token.Token]
		wantErr bool
	}{
		{name: "one source", sources: []request_parser.RequestParser[*session_token.Token]{source(nil, nil)}},
		{name: "no sources", wantErr: true},
		{name: "a nil source", sources: []request_parser.RequestParser[*session_token.Token]{source(nil, nil), nil}, wantErr: true},
		{name: "a typed nil source", sources: []request_parser.RequestParser[*session_token.Token]{(*authorizer_request_parser.Parser)(nil)}, wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			parser, err := New(testCase.sources...)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, testCase.wantErr)
			}
			if err == nil && len(parser.Sources) != len(testCase.sources) {
				t.Errorf("sources: got %d, want %d", len(parser.Sources), len(testCase.sources))
			}
		})
	}
}
