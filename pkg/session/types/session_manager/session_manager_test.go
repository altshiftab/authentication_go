package session_manager

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	databaseErrors "github.com/altshiftab/authentication_go/pkg/database/errors"
	accountPkg "github.com/altshiftab/authentication_go/pkg/database/types/account"
	authenticationPkg "github.com/altshiftab/authentication_go/pkg/database/types/authentication"
	"github.com/altshiftab/authentication_go/pkg/database/types/tenant"
	sessionErrors "github.com/altshiftab/authentication_go/pkg/session/errors"
	"github.com/altshiftab/authentication_go/pkg/session/types/authentication_method"
	"github.com/altshiftab/authentication_go/pkg/session/types/authorizer_request_parser"
	"github.com/altshiftab/authentication_go/pkg/session/types/authorizer_request_parser/authorizer_request_parser_config"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager/mint_token_config"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager/session_manager_config"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_token"
	altshiftCryptoEddsa "github.com/altshiftab/utils_go/pkg/crypto/eddsa"
	altshiftCryptoInterfaces "github.com/altshiftab/utils_go/pkg/crypto/interfaces"
	altshiftSqlTesting "github.com/altshiftab/utils_go/pkg/database/sql/testing"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	endpointPkg "github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/token_header_extractor"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	altshiftHttpTypes "github.com/altshiftab/utils_go/pkg/http/types"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail/problem_detail_config"
	altshiftJws "github.com/altshiftab/utils_go/pkg/json/jose/jws"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claim_strings"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claims/registered_claims"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claims/session_claims"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/numeric_date"
	altshiftLog "github.com/altshiftab/utils_go/pkg/log"
)

// Errors the tests' stand-ins fail with.
var (
	errTestSelect               = errors.New("boom")
	errTestInsertAuthentication = errors.New("db down")
	errTestInsertDbsc           = errors.New("dbsc boom")
)

const (
	testIssuer       = "test-issuer"
	testCookieDomain = "example.com"
	testEmail        = "user@example.com"
	testAccountId    = "test-account-id"
	testAuthId       = "test-authentication-id"
)

func newTestSigner(t *testing.T) *altshiftCryptoEddsa.Method {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519 generate key: %v", err)
	}
	return &altshiftCryptoEddsa.Method{PrivateKey: privateKey, PublicKey: publicKey}
}

type stubs struct {
	account        *accountPkg.Account
	selectErr      error
	authentication *authenticationPkg.Authentication
	insertAuthErr  error
	insertDbscErr  error
	dbscChallenges []string
	insertedAuth   int
}

func newManager(t *testing.T, signer altshiftCryptoInterfaces.NamedSigner, s *stubs, options ...session_manager_config.Option) *Manager {
	t.Helper()

	db := altshiftSqlTesting.NewDb()

	m, err := New(
		signer,
		db,
		testIssuer,
		testCookieDomain,
		append([]session_manager_config.Option{session_manager_config.WithSelectEmailAddressAccount(
			func(_ context.Context, _ string, _ *sql.DB) (*accountPkg.Account, error) {
				if s.selectErr != nil {
					return nil, s.selectErr
				}
				return s.account, nil
			},
		),
			session_manager_config.WithInsertAuthentication(
				func(_ context.Context, _ string, _ []byte, _ time.Duration, _ *authenticationPkg.ClientMetadata, _ *sql.DB) (*authenticationPkg.Authentication, error) {
					s.insertedAuth++
					if s.insertAuthErr != nil {
						return nil, s.insertAuthErr
					}
					return s.authentication, nil
				},
			),
			session_manager_config.WithInsertDbscChallenge(
				func(_ context.Context, challenge string, _ string, _ time.Duration, _ *sql.DB) error {
					s.dbscChallenges = append(s.dbscChallenges, challenge)
					return s.insertDbscErr
				},
			)}, options...)...,
	)
	if err != nil {
		t.Fatalf("session manager new: %v", err)
	}
	return m
}

func newAccount() *accountPkg.Account {
	return &accountPkg.Account{
		Id:           testAccountId,
		EmailAddress: testEmail,
		Roles:        []string{"role"},
	}
}

func newAccountWithTenant() *accountPkg.Account {
	a := newAccount()
	a.Tenant = &tenant.Tenant{Id: "cust-id", Name: "Acme"}
	return a
}

func newAuthentication() *authenticationPkg.Authentication {
	now := time.Now()
	expires := now.Add(time.Hour)
	return &authenticationPkg.Authentication{
		Id:        testAuthId,
		Account:   newAccount(),
		CreatedAt: &now,
		ExpiresAt: &expires,
	}
}

func TestNew(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)
	db := altshiftSqlTesting.NewDb()
	// Not deferred: the subtests are parallel and run after this function returns.
	t.Cleanup(func() { _ = db.Close() })

	tests := []struct {
		name         string
		signer       altshiftCryptoInterfaces.NamedSigner
		db           *sql.DB
		issuer       string
		cookieDomain string
		options      []session_manager_config.Option
		wantTenant   string
		wantErr      bool
	}{
		{name: "success", signer: signer, db: db, issuer: testIssuer, cookieDomain: testCookieDomain},
		{
			name:         "clearing its own cookie",
			signer:       signer,
			db:           db,
			issuer:       testIssuer,
			cookieDomain: testCookieDomain,
			options:      []session_manager_config.Option{session_manager_config.WithClearOwnCookie(true)},
		},
		{
			name:         "clearing its own cookie, of no name",
			signer:       signer,
			db:           db,
			issuer:       testIssuer,
			cookieDomain: testCookieDomain,
			options: []session_manager_config.Option{
				session_manager_config.WithClearOwnCookie(true),
				session_manager_config.WithCookieName(""),
			},
			wantErr: true,
		},
		{
			name:         "a fixed tenant",
			signer:       signer,
			db:           db,
			issuer:       testIssuer,
			cookieDomain: testCookieDomain,
			options:      []session_manager_config.Option{session_manager_config.WithTenant("acme", "Acme AB")},
			wantTenant:   "acme:Acme AB",
		},
		{
			name:         "a fixed tenant of no id",
			signer:       signer,
			db:           db,
			issuer:       testIssuer,
			cookieDomain: testCookieDomain,
			options:      []session_manager_config.Option{session_manager_config.WithTenant("", "Acme AB")},
			wantErr:      true,
		},
		{
			// Two settings left unset: a login meant to serve one tenant serving none would be
			// noticed only at the first sign-in.
			name:         "a fixed tenant of neither id nor name",
			signer:       signer,
			db:           db,
			issuer:       testIssuer,
			cookieDomain: testCookieDomain,
			options:      []session_manager_config.Option{session_manager_config.WithTenant("", "")},
			wantErr:      true,
		},
		{
			name:         "a fixed tenant whose id holds a colon",
			signer:       signer,
			db:           db,
			issuer:       testIssuer,
			cookieDomain: testCookieDomain,
			options:      []session_manager_config.Option{session_manager_config.WithTenant("ac:me", "Acme AB")},
			wantErr:      true,
		},
		{
			name:         "recording the details with no insert to record them by",
			signer:       signer,
			db:           db,
			issuer:       testIssuer,
			cookieDomain: testCookieDomain,
			options: []session_manager_config.Option{
				session_manager_config.WithRecordAuthenticationDetails(true),
				session_manager_config.WithInsertAuthenticationWithDetails(nil),
			},
			wantErr: true,
		},
		{name: "nil signer", signer: nil, db: db, issuer: testIssuer, cookieDomain: testCookieDomain, wantErr: true},
		{name: "nil db", signer: signer, db: nil, issuer: testIssuer, cookieDomain: testCookieDomain, wantErr: true},
		{name: "empty issuer", signer: signer, db: db, issuer: "", cookieDomain: testCookieDomain, wantErr: true},
		{name: "empty cookie domain", signer: signer, db: db, issuer: testIssuer, cookieDomain: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m, err := New(tt.signer, tt.db, tt.issuer, tt.cookieDomain, tt.options...)
			if (err != nil) != tt.wantErr {
				t.Fatalf("New() err = %v, wantErr = %v", err, tt.wantErr)
			}
			if err == nil && m.Tenant.AuthorizedParty() != tt.wantTenant {
				t.Errorf("tenant: got %q, want %q", m.Tenant.AuthorizedParty(), tt.wantTenant)
			}
		})
	}
}

func TestManager_CreateSession(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)

	tests := []struct {
		name          string
		authMethod    string
		emailAddress  string
		mutateManager func(*Manager)
		stubs         *stubs

		wantStatus int
		wantDetail string
		wantHeader []string
		wantBareOK bool
	}{
		{
			name:         "success",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs: &stubs{
				account:        newAccount(),
				authentication: newAuthentication(),
			},
			wantBareOK: true,
			wantHeader: []string{"Set-Cookie", "Secure-Session-Registration"},
		},
		{
			name:         "success with tenant",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs: &stubs{
				account:        newAccountWithTenant(),
				authentication: newAuthentication(),
			},
			wantBareOK: true,
			wantHeader: []string{"Set-Cookie", "Secure-Session-Registration"},
		},
		{
			name:         "empty auth method",
			authMethod:   "",
			emailAddress: testEmail,
			stubs:        &stubs{account: newAccount(), authentication: newAuthentication()},
		},
		{
			name:          "nil signer",
			authMethod:    authentication_method.Sso,
			emailAddress:  testEmail,
			mutateManager: func(m *Manager) { m.Signer = nil },
			stubs:         &stubs{account: newAccount(), authentication: newAuthentication()},
		},
		{
			name:          "empty dbsc algs",
			authMethod:    authentication_method.Sso,
			emailAddress:  testEmail,
			mutateManager: func(m *Manager) { m.DbscAlgs = nil },
			stubs:         &stubs{account: newAccount(), authentication: newAuthentication()},
		},
		{
			name:          "empty dbsc register path",
			authMethod:    authentication_method.Sso,
			emailAddress:  testEmail,
			mutateManager: func(m *Manager) { m.DbscRegisterPath = "" },
			stubs:         &stubs{account: newAccount(), authentication: newAuthentication()},
		},
		{
			name:          "empty cookie domain",
			authMethod:    authentication_method.Sso,
			emailAddress:  testEmail,
			mutateManager: func(m *Manager) { m.CookieDomain = "" },
			stubs:         &stubs{account: newAccount(), authentication: newAuthentication()},
		},
		{
			name:         "empty email",
			authMethod:   authentication_method.Sso,
			emailAddress: "",
			stubs:        &stubs{account: newAccount(), authentication: newAuthentication()},
		},
		{
			name:         "account not found",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs:        &stubs{selectErr: sql.ErrNoRows},
			wantStatus:   403,
			wantDetail:   "The email address is not associated with an account.",
		},
		{
			name:         "select account error",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs:        &stubs{selectErr: errTestSelect},
		},
		{
			name:         "nil account from selector",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs:        &stubs{account: nil, authentication: newAuthentication()},
		},
		{
			name:         "empty account id",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs: &stubs{
				account:        &accountPkg.Account{EmailAddress: testEmail},
				authentication: newAuthentication(),
			},
		},
		{
			name:         "empty account email",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs: &stubs{
				account:        &accountPkg.Account{Id: testAccountId},
				authentication: newAuthentication(),
			},
		},
		{
			name:         "tenant empty id",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs: &stubs{
				account: &accountPkg.Account{
					Id:           testAccountId,
					EmailAddress: testEmail,
					Tenant:       &tenant.Tenant{Name: "Acme"},
				},
				authentication: newAuthentication(),
			},
		},
		{
			name:         "tenant empty name",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs: &stubs{
				account: &accountPkg.Account{
					Id:           testAccountId,
					EmailAddress: testEmail,
					Tenant:       &tenant.Tenant{Id: "cust-id"},
				},
				authentication: newAuthentication(),
			},
		},
		{
			name:         "locked account",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs: &stubs{
				account:        &accountPkg.Account{Id: testAccountId, EmailAddress: testEmail, Locked: true},
				authentication: newAuthentication(),
			},
			wantStatus: 403,
			wantDetail: "The account is locked.",
		},
		{
			name:         "id token reuse",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs:        &stubs{account: newAccount(), insertAuthErr: databaseErrors.ErrIdTokenAlreadyUsed},
			wantStatus:   409,
			wantDetail:   "This sign-in link has already been used.",
		},
		{
			name:         "insert authentication error",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs:        &stubs{account: newAccount(), insertAuthErr: errTestInsertAuthentication},
		},
		{
			name:         "nil authentication from inserter",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs:        &stubs{account: newAccount(), authentication: nil},
		},
		{
			name:         "empty authentication id",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs: &stubs{
				account: newAccount(),
				authentication: &authenticationPkg.Authentication{
					CreatedAt: ptrTime(time.Now()),
					ExpiresAt: ptrTime(time.Now().Add(time.Hour)),
				},
			},
		},
		{
			name:         "insert dbsc challenge error",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs:        &stubs{account: newAccount(), authentication: newAuthentication(), insertDbscErr: errTestInsertDbsc},
		},
		{
			name:         "nil authentication expires at",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs: &stubs{
				account: newAccount(),
				authentication: &authenticationPkg.Authentication{
					Id:        testAuthId,
					CreatedAt: ptrTime(time.Now()),
				},
			},
		},
		{
			name:         "nil authentication created at",
			authMethod:   authentication_method.Sso,
			emailAddress: testEmail,
			stubs: &stubs{
				account: newAccount(),
				authentication: &authenticationPkg.Authentication{
					Id:        testAuthId,
					ExpiresAt: ptrTime(time.Now().Add(time.Hour)),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			m := newManager(t, signer, tt.stubs)
			defer m.Db.Close()

			if tt.mutateManager != nil {
				tt.mutateManager(m)
			}

			resp, respErr := m.CreateSession(context.Background(), tt.authMethod, tt.emailAddress, []byte("hash"))

			if tt.wantBareOK {
				if respErr != nil {
					t.Fatalf("expected ok, got response error: %+v", respErr)
				}
				if resp == nil {
					t.Fatalf("expected response, got nil")
				}
				seen := map[string]bool{}
				for _, h := range resp.Headers {
					seen[h.Name] = true
				}
				for _, want := range tt.wantHeader {
					if !seen[want] {
						t.Errorf("missing expected header %q", want)
					}
				}
				return
			}

			if respErr == nil {
				t.Fatalf("expected response error, got nil (response=%+v)", resp)
			}
			if tt.wantStatus != 0 {
				if respErr.ProblemDetail == nil {
					t.Fatalf("expected problem detail, got nil")
				}
				if respErr.ProblemDetail.Status != tt.wantStatus {
					t.Errorf("status: got %d, want %d", respErr.ProblemDetail.Status, tt.wantStatus)
				}
				if tt.wantDetail != "" && respErr.ProblemDetail.Detail != tt.wantDetail {
					t.Errorf("detail: got %q, want %q", respErr.ProblemDetail.Detail, tt.wantDetail)
				}
			} else if respErr.ServerError == nil {
				t.Errorf("expected server error, got %+v", respErr)
			}

			// No refusal carries the address, as the log writes it: one with no account is
			// someone else's, or a typo of it.
			if tt.emailAddress != "" {
				for _, err := range []error{respErr.ClientError, respErr.ServerError} {
					if err == nil {
						continue
					}
					written := fmt.Sprint((&altshiftLog.ErrorContextExtractor{}).MakeErrorAttrs(err))
					if strings.Contains(written, tt.emailAddress) {
						t.Errorf("%s: the address is in the error: %s", tt.name, written)
					}
				}
			}
		})
	}
}

func makeSessionToken(t *testing.T, mutate func(*session_claims.Claims)) *session_token.Token {
	t.Helper()
	now := time.Now()
	claims := &session_claims.Claims{
		Claims: registered_claims.Claims{
			Id:        testAuthId + ":session-id",
			Issuer:    testIssuer,
			Subject:   testAccountId + ":" + testEmail,
			Audience:  claim_strings.ClaimStrings{testCookieDomain},
			ExpiresAt: numeric_date.New(now.Add(time.Hour)),
			NotBefore: numeric_date.New(now),
			IssuedAt:  numeric_date.New(now),
		},
		AuthenticationMethods: []string{authentication_method.Sso},
		AuthenticatedAt:       numeric_date.New(now),
		Roles:                 []string{"role"},
	}
	if mutate != nil {
		mutate(claims)
	}
	tok, err := session_token.Parse(claims)
	if err != nil {
		t.Fatalf("session_token.Parse: %v", err)
	}
	return tok
}

func TestManager_RefreshSession(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)

	validAuth := newAuthentication()
	endedAuth := &authenticationPkg.Authentication{
		Id:        testAuthId,
		ExpiresAt: ptrTime(time.Now().Add(time.Hour)),
		Ended:     true,
	}
	expiredAuth := &authenticationPkg.Authentication{
		Id:        testAuthId,
		ExpiresAt: ptrTime(time.Now().Add(-time.Hour)),
	}
	lockedAccountAuth := newAuthentication()
	lockedAccountAuth.Account.Locked = true
	nilAccountAuth := newAuthentication()
	nilAccountAuth.Account = nil
	tokenNoClaims := &session_token.Token{}

	tests := []struct {
		name           string
		authentication *authenticationPkg.Authentication
		sessionToken   *session_token.Token
		authMethod     string
		mutateManager  func(*Manager)

		wantStatus    int
		wantDetail    string
		wantClearSite bool
		wantOK        bool
	}{
		{
			name:           "success",
			authentication: validAuth,
			sessionToken:   makeSessionToken(t, nil),
			authMethod:     authentication_method.Refresh,
			wantOK:         true,
		},
		{
			name:           "nil authentication",
			authentication: nil,
			sessionToken:   makeSessionToken(t, nil),
			authMethod:     authentication_method.Refresh,
		},
		{
			name:           "nil session token",
			authentication: validAuth,
			sessionToken:   nil,
			authMethod:     authentication_method.Refresh,
		},
		{
			name:           "empty auth method",
			authentication: validAuth,
			sessionToken:   makeSessionToken(t, nil),
			authMethod:     "",
		},
		{
			name:           "nil signer",
			authentication: validAuth,
			sessionToken:   makeSessionToken(t, nil),
			authMethod:     authentication_method.Refresh,
			mutateManager:  func(m *Manager) { m.Signer = nil },
		},
		{
			name:           "ended authentication",
			authentication: endedAuth,
			sessionToken:   makeSessionToken(t, nil),
			authMethod:     authentication_method.Refresh,
			wantStatus:     401,
			wantDetail:     "The session's authentication has ended.",
		},
		{
			name:           "expired authentication",
			authentication: expiredAuth,
			sessionToken:   makeSessionToken(t, nil),
			authMethod:     authentication_method.Refresh,
			wantStatus:     401,
			wantDetail:     "The session's authentication has expired.",
		},
		{
			name:           "locked account",
			authentication: lockedAccountAuth,
			sessionToken:   makeSessionToken(t, nil),
			authMethod:     authentication_method.Refresh,
			wantStatus:     403,
			wantDetail:     "The account is locked.",
		},
		{
			name:           "nil account",
			authentication: nilAccountAuth,
			sessionToken:   makeSessionToken(t, nil),
			authMethod:     authentication_method.Refresh,
		},
		{
			name:           "session token without claims",
			authentication: validAuth,
			sessionToken:   tokenNoClaims,
			authMethod:     authentication_method.Refresh,
		},
		{
			name:           "session token without claims with idle duration",
			authentication: validAuth,
			sessionToken:   tokenNoClaims,
			authMethod:     authentication_method.Refresh,
			mutateManager:  func(m *Manager) { m.IdleDuration = 30 * time.Minute },
		},
		{
			name:           "session token without expires at with idle duration",
			authentication: validAuth,
			sessionToken:   makeSessionToken(t, func(c *session_claims.Claims) { c.ExpiresAt = nil }),
			authMethod:     authentication_method.Refresh,
			mutateManager:  func(m *Manager) { m.IdleDuration = 30 * time.Minute },
		},
		{
			name:           "expired within idle duration",
			authentication: validAuth,
			sessionToken:   makeSessionToken(t, expiredAgo(29*time.Minute)),
			authMethod:     authentication_method.Refresh,
			mutateManager:  func(m *Manager) { m.IdleDuration = 30 * time.Minute },
			wantOK:         true,
		},
		{
			name:           "expired past idle duration",
			authentication: validAuth,
			sessionToken:   makeSessionToken(t, expiredAgo(31*time.Minute)),
			authMethod:     authentication_method.Refresh,
			mutateManager:  func(m *Manager) { m.IdleDuration = 30 * time.Minute },
			wantStatus:     401,
			wantDetail:     "The session has been idle for too long.",
			wantClearSite:  true,
		},
		{
			name:           "expired long ago without idle duration",
			authentication: validAuth,
			sessionToken:   makeSessionToken(t, expiredAgo(11*time.Hour)),
			authMethod:     authentication_method.Refresh,
			wantOK:         true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			m := newManager(t, signer, &stubs{account: newAccount(), authentication: newAuthentication()})
			defer m.Db.Close()
			if tt.mutateManager != nil {
				tt.mutateManager(m)
			}

			resp, respErr := m.RefreshSession(tt.authentication, tt.sessionToken, tt.authMethod, time.Hour)

			if tt.wantOK {
				if respErr != nil {
					t.Fatalf("expected ok, got response error: %+v", respErr)
				}
				if resp == nil {
					t.Fatalf("expected response, got nil")
				}
				return
			}

			if respErr == nil {
				t.Fatalf("expected response error, got nil (response=%+v)", resp)
			}
			if tt.wantStatus != 0 {
				if respErr.ProblemDetail == nil {
					t.Fatalf("expected problem detail, got nil")
				}
				if respErr.ProblemDetail.Status != tt.wantStatus {
					t.Errorf("status: got %d, want %d", respErr.ProblemDetail.Status, tt.wantStatus)
				}
				if tt.wantDetail != "" && respErr.ProblemDetail.Detail != tt.wantDetail {
					t.Errorf("detail: got %q, want %q", respErr.ProblemDetail.Detail, tt.wantDetail)
				}
				if tt.wantClearSite && !slices.ContainsFunc(respErr.Headers, func(h *response.HeaderEntry) bool {
					return h != nil && h.Name == "Clear-Site-Data" && h.Value == `"cookies"`
				}) {
					t.Errorf("expected Clear-Site-Data, got headers %+v", respErr.Headers)
				}
			} else if respErr.ServerError == nil {
				t.Errorf("expected server error, got %+v", respErr)
			}
		})
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

// expiredAgo makes a token that expired the given duration ago, after a fifteen minute lifetime.
func expiredAgo(ago time.Duration) func(*session_claims.Claims) {
	return func(c *session_claims.Claims) {
		expiresAt := time.Now().Add(-ago)
		c.ExpiresAt = numeric_date.New(expiresAt)
		c.NotBefore = numeric_date.New(expiresAt.Add(-15 * time.Minute))
		c.IssuedAt = c.NotBefore
	}
}

func TestManager_RefreshSession_RolesFromAccount(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)
	m := newManager(t, signer, &stubs{})
	defer m.Db.Close()

	authentication := newAuthentication()
	authentication.Account.Roles = []string{"updated-role"}

	resp, respErr := m.RefreshSession(
		authentication,
		makeSessionToken(t, nil),
		authentication_method.Refresh,
		time.Hour,
	)
	if respErr != nil {
		t.Fatalf("expected ok, got response error: %+v", respErr)
	}
	if resp == nil {
		t.Fatalf("expected response, got nil")
	}

	var setCookie string
	for _, header := range resp.Headers {
		if header.Name == "Set-Cookie" {
			setCookie = header.Value
		}
	}
	if setCookie == "" {
		t.Fatalf("missing Set-Cookie header")
	}

	cookiePair, _, _ := strings.Cut(setCookie, ";")
	_, tokenString, found := strings.Cut(cookiePair, "=")
	if !found {
		t.Fatalf("malformed cookie pair: %q", cookiePair)
	}

	tokenParts := strings.Split(tokenString, ".")
	if len(tokenParts) != 3 {
		t.Fatalf("unexpected jwt part count: %d", len(tokenParts))
	}
	payloadData, err := base64.RawURLEncoding.DecodeString(tokenParts[1])
	if err != nil {
		t.Fatalf("base64 decode jwt payload: %v", err)
	}
	var payload struct {
		Roles []string `json:"roles"`
	}
	if err := json.Unmarshal(payloadData, &payload); err != nil {
		t.Fatalf("json unmarshal jwt payload: %v", err)
	}

	if want := []string{"updated-role"}; !slices.Equal(payload.Roles, want) {
		t.Errorf("roles: got %v, want %v", payload.Roles, want)
	}
}

// A renewed session names the tenant the account belongs to now, as it holds the roles the account
// holds now, and not the tenant the session it renews named: an account moved to another tenant, or
// taken out of one, is not renewed into the tenant it left. A login serving one tenant renews for that
// one whatever the account says.
func TestManager_RefreshSession_TenantFromAccount(t *testing.T) {
	t.Parallel()

	const oldAuthorizedParty = "old-id:Old AB"
	newTenant := &tenant.Tenant{Id: "new-id", Name: "New AB"}

	testCases := []struct {
		name           string
		options        []session_manager_config.Option
		sessionParty   string
		accountTenant  *tenant.Tenant
		wantTenantId   string
		wantTenantName string
	}{
		{name: "moved to another tenant", sessionParty: oldAuthorizedParty, accountTenant: newTenant, wantTenantId: "new-id", wantTenantName: "New AB"},
		{name: "taken out of its tenant", sessionParty: oldAuthorizedParty},
		{name: "given a tenant", accountTenant: newTenant, wantTenantId: "new-id", wantTenantName: "New AB"},
		{name: "kept in its tenant", sessionParty: "new-id:New AB", accountTenant: newTenant, wantTenantId: "new-id", wantTenantName: "New AB"},
		{
			name:           "a fixed tenant over the account's",
			options:        []session_manager_config.Option{session_manager_config.WithTenant("acme", "Acme AB")},
			sessionParty:   oldAuthorizedParty,
			accountTenant:  newTenant,
			wantTenantId:   "acme",
			wantTenantName: "Acme AB",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			m := newManager(t, newTestSigner(t), &stubs{}, testCase.options...)
			t.Cleanup(func() { _ = m.Db.Close() })

			authentication := newAuthentication()
			authentication.Account.Tenant = testCase.accountTenant

			session := makeSessionToken(t, func(claims *session_claims.Claims) {
				claims.AuthorizedParty = testCase.sessionParty
			})
			resp, respErr := m.RefreshSession(authentication, session, authentication_method.Refresh, time.Hour)
			if respErr != nil {
				t.Fatalf("refresh session: %+v", respErr)
			}
			if resp == nil {
				t.Fatal("no response")
			}

			renewed := parseSessionToken(t, sessionCookieValue(t, resp.Headers))
			if renewed.TenantId != testCase.wantTenantId || renewed.TenantName != testCase.wantTenantName {
				t.Errorf("tenant %q (%q), want %q (%q)", renewed.TenantId, renewed.TenantName, testCase.wantTenantId, testCase.wantTenantName)
			}
		})
	}
}

// sessionCookieAndTokenExpiry returns the session cookie's expiry and the expiry of the session
// token it carries.
func sessionCookieAndTokenExpiry(t *testing.T, headers []*response.HeaderEntry) (time.Time, time.Time) {
	t.Helper()

	var setCookie string
	for _, header := range headers {
		if header != nil && header.Name == "Set-Cookie" {
			setCookie = header.Value
		}
	}
	if setCookie == "" {
		t.Fatalf("missing Set-Cookie header")
	}

	cookie, err := http.ParseSetCookie(setCookie)
	if err != nil {
		t.Fatalf("parse set cookie: %v", err)
	}

	tokenParts := strings.Split(cookie.Value, ".")
	if len(tokenParts) != 3 {
		t.Fatalf("unexpected jwt part count: %d", len(tokenParts))
	}
	payloadData, err := base64.RawURLEncoding.DecodeString(tokenParts[1])
	if err != nil {
		t.Fatalf("base64 decode jwt payload: %v", err)
	}
	var payload struct {
		ExpiresAt int64 `json:"exp"`
	}
	if err := json.Unmarshal(payloadData, &payload); err != nil {
		t.Fatalf("json unmarshal jwt payload: %v", err)
	}

	return cookie.Expires, time.Unix(payload.ExpiresAt, 0)
}

// TestManager_CookieOutlivesSessionToken asserts that the session cookie expires with the
// authentication rather than with the short-lived session token it carries. Expiring it with the
// token would end the session at the first token expiry, leaving the refresh endpoint unreachable
// and the authentication's own lifetime unused.
func TestManager_CookieOutlivesSessionToken(t *testing.T) {
	t.Parallel()

	const sessionDuration = 15 * time.Minute

	signer := newTestSigner(t)
	authenticationExpiresAt := time.Now().Add(7 * 24 * time.Hour)

	testCases := []struct {
		name    string
		refresh bool
		// A DBSC-bound session is refreshed by the browser when the cookie expires, so its cookie
		// must keep expiring with the token rather than outliving it.
		dbsc bool
	}{
		{name: "create session"},
		{name: "refresh session", refresh: true},
		{name: "dbsc refresh session", refresh: true, dbsc: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			authentication := newAuthentication()
			authentication.ExpiresAt = &authenticationExpiresAt

			m := newManager(t, signer, &stubs{account: newAccount(), authentication: authentication})
			defer m.Db.Close()
			m.InitialSessionDuration = sessionDuration

			var headers []*response.HeaderEntry
			if testCase.refresh {
				refreshMethod := authentication_method.Refresh
				if testCase.dbsc {
					refreshMethod = authentication_method.Dbsc
				}

				resp, respErr := m.RefreshSession(
					authentication,
					makeSessionToken(t, nil),
					refreshMethod,
					sessionDuration,
				)
				if respErr != nil {
					t.Fatalf("refresh session: %+v", respErr)
				}
				headers = resp.Headers
			} else {
				resp, respErr := m.CreateSession(
					context.Background(),
					authentication_method.Sso,
					testEmail,
					[]byte("hash"),
				)
				if respErr != nil {
					t.Fatalf("create session: %+v", respErr)
				}
				headers = resp.Headers
			}

			cookieExpiresAt, tokenExpiresAt := sessionCookieAndTokenExpiry(t, headers)

			if testCase.dbsc {
				if cookieExpiresAt.Sub(tokenExpiresAt).Abs() > time.Minute {
					t.Errorf(
						"cookie expiry %s, expected the session token expiry %s",
						cookieExpiresAt, tokenExpiresAt,
					)
				}
				return
			}

			if cookieExpiresAt.Sub(authenticationExpiresAt).Abs() > time.Minute {
				t.Errorf(
					"cookie expiry %s, expected the authentication expiry %s",
					cookieExpiresAt, authenticationExpiresAt,
				)
			}

			if !tokenExpiresAt.Before(cookieExpiresAt) {
				t.Errorf(
					"session token expiry %s is not before the cookie expiry %s",
					tokenExpiresAt, cookieExpiresAt,
				)
			}

			if expected := time.Now().Add(sessionDuration); tokenExpiresAt.Sub(expected).Abs() > time.Minute {
				t.Errorf("session token expiry %s, expected roughly %s", tokenExpiresAt, expected)
			}
		})
	}
}

// TestManager_MintSession covers issuing a session for an authentication that presents no session
// token, which is how a device bound session is refreshed.
func TestManager_MintSession(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)

	testCases := []struct {
		name           string
		mutate         func(*authenticationPkg.Authentication)
		wantOk         bool
		wantStatusCode int
	}{
		{name: "success", wantOk: true},
		{
			name:           "ended authentication",
			mutate:         func(a *authenticationPkg.Authentication) { a.Ended = true },
			wantStatusCode: 401,
		},
		{
			name:           "expired authentication",
			mutate:         func(a *authenticationPkg.Authentication) { a.ExpiresAt = ptrTime(time.Now().Add(-time.Hour)) },
			wantStatusCode: 401,
		},
		{
			name:           "locked account",
			mutate:         func(a *authenticationPkg.Authentication) { a.Account.Locked = true },
			wantStatusCode: 403,
		},
		{
			name:   "missing account identity",
			mutate: func(a *authenticationPkg.Authentication) { a.Account.EmailAddress = "" },
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			authentication := newAuthentication()
			if testCase.mutate != nil {
				testCase.mutate(authentication)
			}

			m := newManager(t, signer, &stubs{account: newAccount(), authentication: authentication})
			defer m.Db.Close()

			resp, respErr := m.MintSession(authentication, authentication_method.Dbsc, 15*time.Minute)

			if !testCase.wantOk {
				if respErr == nil {
					t.Fatalf("expected a response error")
				}
				if problemDetail := respErr.ProblemDetail; problemDetail != nil {
					if problemDetail.Status != testCase.wantStatusCode {
						t.Errorf("got status %d, expected %d", problemDetail.Status, testCase.wantStatusCode)
					}
				} else if testCase.wantStatusCode != 0 {
					t.Errorf("expected a problem detail with status %d", testCase.wantStatusCode)
				}
				return
			}

			if respErr != nil {
				t.Fatalf("mint session: %+v", respErr)
			}

			cookieExpiresAt, tokenExpiresAt := sessionCookieAndTokenExpiry(t, resp.Headers)

			// The session is device bound, so the cookie must expire with the token to keep the
			// browser refreshing it.
			if cookieExpiresAt.Sub(tokenExpiresAt).Abs() > time.Minute {
				t.Errorf("cookie expiry %s, expected the token expiry %s", cookieExpiresAt, tokenExpiresAt)
			}

			if expected := time.Now().Add(15 * time.Minute); tokenExpiresAt.Sub(expected).Abs() > time.Minute {
				t.Errorf("token expiry %s, expected roughly %s", tokenExpiresAt, expected)
			}
		})
	}
}

// TestManager_MintSession_IdleBound covers the idle bound for a session that presents no token: a
// device bound one, refreshed because its cookie expired. How long it has sat idle is read from the
// expiry its authentication recorded when it was bound or last refreshed, and past the bound it is
// refused as RefreshSession refuses a token, clearing the cookie. An authentication bound before the
// expiry was recorded has none, and is not measured: refusing it would end every session bound
// before the bound reached device bound sessions at all, however recently it was used.
func TestManager_PastIdleBound(t *testing.T) {
	t.Parallel()

	const idleDuration = 7 * 24 * time.Hour

	testCases := []struct {
		name              string
		idleDuration      time.Duration
		nilAuthentication bool
		sessionExpiredAgo *time.Duration
		wantIdle          bool
	}{
		{name: "refreshed a day ago", idleDuration: idleDuration, sessionExpiredAgo: new(24 * time.Hour)},
		{name: "refreshed eight days ago", idleDuration: idleDuration, sessionExpiredAgo: new(8 * 24 * time.Hour), wantIdle: true},
		{name: "bound before an expiry was recorded", idleDuration: idleDuration},
		{name: "no idle bound, refreshed long ago", sessionExpiredAgo: new(19 * 24 * time.Hour)},
		{name: "no authentication", idleDuration: idleDuration, nilAuthentication: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			manager := &Manager{IdleDuration: testCase.idleDuration}

			var authentication *authenticationPkg.Authentication
			if !testCase.nilAuthentication {
				authentication = &authenticationPkg.Authentication{Id: "test-authentication-id"}
				if ago := testCase.sessionExpiredAgo; ago != nil {
					authentication.SessionExpiresAt = new(time.Now().Add(-*ago))
				}
			}

			idleSince := manager.PastIdleBound(authentication)
			if (idleSince != nil) != testCase.wantIdle {
				t.Fatalf("%s: idle since %v, want idle %v", testCase.name, idleSince, testCase.wantIdle)
			}
			if idleSince != nil && authentication != nil && !idleSince.Equal(*authentication.SessionExpiresAt) {
				t.Errorf("%s: idle since %v, want %v", testCase.name, idleSince, authentication.SessionExpiresAt)
			}
		})
	}
}

func TestManager_MintSession_IdleBound(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)

	const idleDuration = 7 * 24 * time.Hour

	testCases := []struct {
		name              string
		idleDuration      time.Duration
		sessionExpiredAgo *time.Duration
		wantIdle          bool
	}{
		{name: "refreshed a day ago", idleDuration: idleDuration, sessionExpiredAgo: new(24 * time.Hour)},
		{name: "refreshed just short of the bound", idleDuration: idleDuration, sessionExpiredAgo: new(idleDuration - time.Minute)},
		{name: "refreshed eight days ago", idleDuration: idleDuration, sessionExpiredAgo: new(8 * 24 * time.Hour), wantIdle: true},
		{name: "bound before an expiry was recorded", idleDuration: idleDuration},
		{name: "no idle bound, refreshed long ago", sessionExpiredAgo: new(19 * 24 * time.Hour)},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			now := time.Now()
			authentication := newAuthentication()
			authentication.CreatedAt = new(now.Add(-20 * 24 * time.Hour))
			authentication.ExpiresAt = new(now.Add(10 * 24 * time.Hour))
			if expiredAgo := testCase.sessionExpiredAgo; expiredAgo != nil {
				authentication.SessionExpiresAt = new(now.Add(-*expiredAgo))
			}

			m := newManager(t, signer, &stubs{account: newAccount(), authentication: authentication})
			defer m.Db.Close()
			m.IdleDuration = testCase.idleDuration

			resp, respErr := m.MintSession(authentication, authentication_method.Dbsc, 15*time.Minute)

			if !testCase.wantIdle {
				if respErr != nil {
					t.Fatalf("%s: mint session: %+v", testCase.name, respErr)
				}
				if resp == nil {
					t.Fatalf("%s: no response", testCase.name)
				}
				return
			}

			if respErr == nil {
				t.Fatalf("%s: an idle session was minted a token", testCase.name)
			}
			if !errors.Is(respErr.ClientError, sessionErrors.ErrIdleSession) {
				t.Errorf("%s: client error %v, want %v", testCase.name, respErr.ClientError, sessionErrors.ErrIdleSession)
			}
			if problemDetail := respErr.ProblemDetail; problemDetail == nil || problemDetail.Status != http.StatusUnauthorized {
				t.Errorf("%s: problem detail %+v, want status %d", testCase.name, problemDetail, http.StatusUnauthorized)
			}
			if !slices.ContainsFunc(respErr.Headers, func(header *response.HeaderEntry) bool {
				return header != nil && header.Name == clearSiteDataHeaderName && header.Value == clearSiteDataCookies
			}) {
				t.Errorf("%s: the cookie is not cleared: %+v", testCase.name, respErr.Headers)
			}
		})
	}
}

/*
 * TestManager_MintToken covers what MintSession's caller does not want: the token on its own, for a
 * holder that has no cookie to put it in.
 *
 * The refusals are the same ones MintSession makes, and are asserted here as well as there because
 * this is now where they live -- a token minted against a key must be refused for an authentication
 * that has ended or an account that is locked, and the caller that mints it never touches a cookie.
 */
func TestManager_MintToken(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)

	testCases := []struct {
		name           string
		mutate         func(*authenticationPkg.Authentication)
		wantOk         bool
		wantStatusCode int
	}{
		{name: "success", wantOk: true},
		{
			name:           "ended authentication",
			mutate:         func(a *authenticationPkg.Authentication) { a.Ended = true },
			wantStatusCode: 401,
		},
		{
			name:           "expired authentication",
			mutate:         func(a *authenticationPkg.Authentication) { a.ExpiresAt = ptrTime(time.Now().Add(-time.Hour)) },
			wantStatusCode: 401,
		},
		{
			name:           "locked account",
			mutate:         func(a *authenticationPkg.Authentication) { a.Account.Locked = true },
			wantStatusCode: 403,
		},
		{
			name:   "missing account identity",
			mutate: func(a *authenticationPkg.Authentication) { a.Account.EmailAddress = "" },
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			authentication := newAuthentication()
			if testCase.mutate != nil {
				testCase.mutate(authentication)
			}

			m := newManager(t, signer, &stubs{account: newAccount(), authentication: authentication})
			defer m.Db.Close()

			sessionToken, sessionTokenString, respErr := m.MintToken(
				authentication,
				authentication_method.ApiKey,
				15*time.Minute,
			)

			if !testCase.wantOk {
				if respErr == nil {
					t.Fatalf("expected a response error")
				}
				if sessionToken != nil || sessionTokenString != "" {
					t.Error("A token came back alongside the refusal.")
				}
				if problemDetail := respErr.ProblemDetail; problemDetail != nil {
					if problemDetail.Status != testCase.wantStatusCode {
						t.Errorf("got status %d, expected %d", problemDetail.Status, testCase.wantStatusCode)
					}
				} else if testCase.wantStatusCode != 0 {
					t.Errorf("expected a problem detail with status %d", testCase.wantStatusCode)
				}
				return
			}

			if respErr != nil {
				t.Fatalf("mint token: %+v", respErr)
			}
			if sessionToken == nil {
				t.Fatal("The token is nil.")
			}
			if sessionTokenString == "" {
				t.Fatal("The encoded token is empty.")
			}

			// The method asked for is what the token says it was: it is the whole of what keeps
			// this token out of the endpoints meant for a signed-in person.
			if methods := sessionToken.Claims.AuthenticationMethods; len(methods) != 1 ||
				methods[0] != authentication_method.ApiKey {
				t.Errorf("authentication methods: got %v, want [%s]", methods, authentication_method.ApiKey)
			}

			// And the rest is the session token every consumer already knows how to read.
			if sessionToken.AuthenticationId != authentication.Id {
				t.Errorf("authentication id: got %q, want %q", sessionToken.AuthenticationId, authentication.Id)
			}
			if sessionToken.SubjectId != authentication.Account.Id {
				t.Errorf("subject id: got %q, want %q", sessionToken.SubjectId, authentication.Account.Id)
			}
			if sessionToken.SubjectEmailAddress != authentication.Account.EmailAddress {
				t.Errorf("subject email: got %q", sessionToken.SubjectEmailAddress)
			}

			expiresAt := sessionToken.Claims.ExpiresAt
			if expiresAt == nil {
				t.Fatal("The token carries no expiry.")
			}
			if expected := time.Now().Add(15 * time.Minute); expiresAt.Time.Sub(expected).Abs() > time.Minute {
				t.Errorf("token expiry %s, expected roughly %s", expiresAt.Time, expected)
			}
		})
	}
}

// TestManager_MintToken_KeyClaims: the key a token is bound to ("cnf.jkt") and the registered key it
// was minted by ("client_id"), each written only when given.
func TestManager_MintToken_KeyClaims(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)

	testCases := []struct {
		name              string
		options           []mint_token_config.Option
		wantKeyThumbprint string
		wantApiKeyId      string
	}{
		{name: "a bearer token, as before"},
		{
			name:              "a token bound to a key",
			options:           []mint_token_config.Option{mint_token_config.WithKeyThumbprint("thumbprint")},
			wantKeyThumbprint: "thumbprint",
		},
		{
			name:         "a token naming the key it was minted by",
			options:      []mint_token_config.Option{mint_token_config.WithApiKeyId("key-id")},
			wantApiKeyId: "key-id",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			authentication := newAuthentication()
			m := newManager(t, signer, &stubs{account: newAccount(), authentication: authentication})
			defer m.Db.Close()

			sessionToken, sessionTokenString, respErr := m.MintToken(
				authentication,
				authentication_method.ApiKey,
				15*time.Minute,
				testCase.options...,
			)
			if respErr != nil {
				t.Fatalf("%s: mint token: %+v", testCase.name, respErr)
			}
			if sessionToken == nil {
				t.Fatalf("%s: no token", testCase.name)
			}
			if sessionToken.KeyThumbprint != testCase.wantKeyThumbprint {
				t.Errorf("%s: key thumbprint %q, want %q", testCase.name, sessionToken.KeyThumbprint, testCase.wantKeyThumbprint)
			}

			// What a consumer reads from the encoded token, rather than what the struct says.
			tokenParts := strings.Split(sessionTokenString, ".")
			if len(tokenParts) != 3 {
				t.Fatalf("%s: jwt part count: got %d", testCase.name, len(tokenParts))
			}
			payloadData, err := base64.RawURLEncoding.DecodeString(tokenParts[1])
			if err != nil {
				t.Fatalf("%s: base64 decode payload: %v", testCase.name, err)
			}
			var payload map[string]any
			if err := json.Unmarshal(payloadData, &payload); err != nil {
				t.Fatalf("%s: json unmarshal payload: %v", testCase.name, err)
			}

			decoded, err := session_token.ParsePayload(payload)
			if err != nil {
				t.Fatalf("%s: parse payload: %v", testCase.name, err)
			}
			if decoded.KeyThumbprint != testCase.wantKeyThumbprint {
				t.Errorf("%s: encoded key thumbprint %q, want %q", testCase.name, decoded.KeyThumbprint, testCase.wantKeyThumbprint)
			}
			if _, hasCnf := payload["cnf"]; hasCnf != (testCase.wantKeyThumbprint != "") {
				t.Errorf("%s: cnf present = %v", testCase.name, hasCnf)
			}
			if sessionToken.ApiKeyId != testCase.wantApiKeyId || decoded.ApiKeyId != testCase.wantApiKeyId {
				t.Errorf("%s: api key id %q, encoded %q, want %q", testCase.name, sessionToken.ApiKeyId, decoded.ApiKeyId, testCase.wantApiKeyId)
			}
			if _, hasClientId := payload["client_id"]; hasClientId != (testCase.wantApiKeyId != "") {
				t.Errorf("%s: client_id present = %v", testCase.name, hasClientId)
			}
		})
	}
}

func TestManager_MintToken_Audience(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)

	testCases := []struct {
		name         string
		options      []mint_token_config.Option
		wantAudience string
	}{
		{name: "the cookie domain, as before", wantAudience: testCookieDomain},
		{
			name:         "one service",
			options:      []mint_token_config.Option{mint_token_config.WithAudience("https://vocab.example.com")},
			wantAudience: "https://vocab.example.com",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			authentication := newAuthentication()
			m := newManager(t, signer, &stubs{account: newAccount(), authentication: authentication})
			defer m.Db.Close()

			_, sessionTokenString, respErr := m.MintToken(
				authentication,
				authentication_method.ApiKey,
				15*time.Minute,
				testCase.options...,
			)
			if respErr != nil {
				t.Fatalf("%s: mint token: %+v", testCase.name, respErr)
			}

			// What a consumer reads from the encoded token.
			tokenParts := strings.Split(sessionTokenString, ".")
			if len(tokenParts) != 3 {
				t.Fatalf("%s: jwt part count: got %d", testCase.name, len(tokenParts))
			}
			payloadData, err := base64.RawURLEncoding.DecodeString(tokenParts[1])
			if err != nil {
				t.Fatalf("%s: base64 decode payload: %v", testCase.name, err)
			}
			var payload struct {
				Audience claim_strings.ClaimStrings `json:"aud"`
			}
			if err := json.Unmarshal(payloadData, &payload); err != nil {
				t.Fatalf("%s: json unmarshal payload: %v", testCase.name, err)
			}
			if !slices.Equal(payload.Audience, claim_strings.ClaimStrings{testCase.wantAudience}) {
				t.Errorf("%s: audience %v, want [%s]", testCase.name, payload.Audience, testCase.wantAudience)
			}
		})
	}
}

/*
 * A token minted against a key carries what the account is -- its roles and its tenant -- and says
 * how it was come by, and the authorizers go by that saying: one built for browser sessions refuses
 * it, and one built for API keys takes it. Asserted on tokens MintToken made rather than on ones put
 * together by hand, so that what the authorizers are held to is what a mint hands out; and with a
 * browser's token beside it, which each authorizer answers the other way, so that a refusal can only
 * have been the "amr".
 */
func TestManager_MintToken_AuthenticationMethod(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)

	authentication := newAuthentication()
	authentication.Account = newAccountWithTenant()
	authentication.Account.Roles = []string{"admin", "user"}

	m := newManager(t, signer, &stubs{account: authentication.Account, authentication: authentication})
	t.Cleanup(func() { _ = m.Db.Close() })

	browserAuthorizer, err := authorizer_request_parser.New(signer, testIssuer, testCookieDomain)
	if err != nil {
		t.Fatalf("authorizer request parser new (browser): %v", err)
	}

	apiKeyAuthorizer, err := authorizer_request_parser.New(
		signer,
		testIssuer,
		testCookieDomain,
		authorizer_request_parser_config.WithTokenExtractor(token_header_extractor.New()),
		authorizer_request_parser_config.WithAuthenticationMethods(authentication_method.ApiKey),
	)
	if err != nil {
		t.Fatalf("authorizer request parser new (api key): %v", err)
	}

	minted := map[string]string{}
	for _, authenticationMethod := range []string{authentication_method.ApiKey, authentication_method.Sso} {
		sessionToken, sessionTokenString, respErr := m.MintToken(authentication, authenticationMethod, 15*time.Minute)
		if respErr != nil {
			t.Fatalf("mint token (%s): %+v", authenticationMethod, respErr)
		}

		if sessionToken == nil || sessionToken.Claims == nil {
			t.Fatalf("mint token (%s): no token came back", authenticationMethod)
		}

		// The claims a consumer decides from: what the account is now, and how the token was come by.
		claims := sessionToken.Claims
		if !slices.Equal(claims.Roles, authentication.Account.Roles) {
			t.Errorf("%s: roles %v, want %v", authenticationMethod, claims.Roles, authentication.Account.Roles)
		}
		if !slices.Equal(claims.AuthenticationMethods, []string{authenticationMethod}) {
			t.Errorf("%s: amr %v, want [%s]", authenticationMethod, claims.AuthenticationMethods, authenticationMethod)
		}
		if claims.AuthorizedParty != "cust-id:Acme" {
			t.Errorf("%s: azp %q, want the account's tenant", authenticationMethod, claims.AuthorizedParty)
		}

		minted[authenticationMethod] = sessionTokenString
	}

	testCases := []struct {
		name                 string
		authenticationMethod string
		authorizer           *authorizer_request_parser.Parser
		header               string
		value                func(string) string
		accepted             bool
	}{
		{
			name:                 "a key's token, by an authorizer built for browser sessions",
			authenticationMethod: authentication_method.ApiKey,
			authorizer:           browserAuthorizer,
			header:               "Cookie",
			value:                func(token string) string { return "session=" + token },
		},
		{
			name:                 "a key's token, by an authorizer built for api keys",
			authenticationMethod: authentication_method.ApiKey,
			authorizer:           apiKeyAuthorizer,
			header:               "Authorization",
			value:                func(token string) string { return "Bearer " + token },
			accepted:             true,
		},
		{
			name:                 "a browser's token, by an authorizer built for browser sessions",
			authenticationMethod: authentication_method.Sso,
			authorizer:           browserAuthorizer,
			header:               "Cookie",
			value:                func(token string) string { return "session=" + token },
			accepted:             true,
		},
		{
			name:                 "a browser's token, by an authorizer built for api keys",
			authenticationMethod: authentication_method.Sso,
			authorizer:           apiKeyAuthorizer,
			header:               "Authorization",
			value:                func(token string) string { return "Bearer " + token },
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			request.Header.Set(testCase.header, testCase.value(minted[testCase.authenticationMethod]))

			sessionToken, responseError := testCase.authorizer.Parse(request)
			if !testCase.accepted {
				if responseError == nil {
					t.Fatal("The token was accepted by an authorizer that does not take its method.")
				}
				if problemDetail := responseError.ProblemDetail; problemDetail == nil || problemDetail.Status != http.StatusUnauthorized {
					t.Errorf("got %+v, want a 401", responseError)
				}
				return
			}

			if responseError != nil {
				t.Fatalf("parse: %+v", responseError)
			}
			if sessionToken.SubjectId != authentication.Account.Id {
				t.Errorf("subject: got %q, want %q", sessionToken.SubjectId, authentication.Account.Id)
			}
			if !slices.Equal(sessionToken.Roles, authentication.Account.Roles) {
				t.Errorf("roles: got %v, want %v", sessionToken.Roles, authentication.Account.Roles)
			}
		})
	}
}

// clientHeaders are what the intil load balancer sets on every request, replacing whatever the
// client sent, and what a client reaching a service by any other way can send of its own accord.
var clientHeaders = map[string][]string{
	"X-Client-Ip-Address":           {"203.0.113.5"},
	"X-Client-Geo-City-Name":        {"Stockholm"},
	"X-Client-Geo-Country-Iso-Code": {"SE"},
}

// firebaseEdges is the range of Firebase Hosting's edges, as Google's front end records them as the
// last X-Forwarded-For entry of a request Firebase forwarded. vvvp_login trusts no such range, but
// reads the client two entries from the right; a service that keeps the range current can trust it
// instead, with the client read past it.
var firebaseEdges = []netip.Prefix{netip.MustParsePrefix("66.249.93.0/24")}

// withHeaders merges header lines, a later map's lines for a name replacing an earlier one's.
func withHeaders(headers ...map[string][]string) map[string][]string {
	merged := make(map[string][]string)
	for _, header := range headers {
		maps.Copy(merged, header)
	}
	return merged
}

func newClientRequest(t *testing.T, remoteAddr string, headers map[string][]string) *http.Request {
	t.Helper()

	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", nil)
	request.RemoteAddr = remoteAddr
	for name, lines := range headers {
		for _, line := range lines {
			request.Header.Add(name, line)
		}
	}
	return request
}

// The metadata of a request served by a mux is what the mux resolved, as it was told to trust the
// proxies in front, and never what the request's own headers say where nothing in front is trusted
// to have written them.
func TestClientMetadataFromContext_ThroughMux(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name               string
		trustForwardedFor  bool
		forwardedForHops   int
		trustClientHeaders bool
		trustedProxies     []netip.Prefix
		remoteAddr         string
		headers            map[string][]string
		want               *authenticationPkg.ClientMetadata
	}{
		{
			// signals_login: the load balancer's address and location, as they were sent. Its
			// X-Forwarded-For keeps what the client sent at the front.
			name:               "signals_login, trusted client headers",
			trustClientHeaders: true,
			remoteAddr:         "10.0.0.1:443",
			headers: withHeaders(clientHeaders, map[string][]string{
				"X-Forwarded-For": {"198.51.100.66, 203.0.113.5, 10.0.0.1"},
				"User-Agent":      {"test-agent"},
			}),
			want: &authenticationPkg.ClientMetadata{
				IpAddress:        "203.0.113.5",
				IpAddressCountry: "Sweden",
				IpAddressCity:    "Stockholm",
				UserAgent:        "test-agent",
			},
		},
		{
			name:               "signals_login, an address recorded as it was sent",
			trustClientHeaders: true,
			remoteAddr:         "10.0.0.1:443",
			headers:            withHeaders(clientHeaders, map[string][]string{"X-Client-Ip-Address": {"::ffff:203.0.113.5"}}),
			want:               &authenticationPkg.ClientMetadata{IpAddress: "::ffff:203.0.113.5", IpAddressCountry: "Sweden", IpAddressCity: "Stockholm"},
		},
		{
			name:               "trusted client headers ahead of a trusted X-Forwarded-For",
			trustForwardedFor:  true,
			trustClientHeaders: true,
			remoteAddr:         "10.0.0.1:443",
			headers:            withHeaders(clientHeaders, map[string][]string{"X-Forwarded-For": {"198.51.100.9, 10.0.0.1"}}),
			want:               &authenticationPkg.ClientMetadata{IpAddress: "203.0.113.5", IpAddressCountry: "Sweden", IpAddressCity: "Stockholm"},
		},
		{
			name:               "trusted client headers without the client's address, and no location",
			trustClientHeaders: true,
			remoteAddr:         "10.0.0.1:443",
			headers: withHeaders(clientHeaders, map[string][]string{
				"X-Client-Ip-Address": nil,
				"X-Forwarded-For":     {"198.51.100.66, 10.0.0.1"},
			}),
			want: &authenticationPkg.ClientMetadata{IpAddress: "10.0.0.1"},
		},
		{
			name:               "the client's address on two lines, and no location",
			trustClientHeaders: true,
			remoteAddr:         "10.0.0.1:443",
			headers:            withHeaders(clientHeaders, map[string][]string{"X-Client-Ip-Address": {"203.0.113.5", "198.51.100.66"}}),
			want:               &authenticationPkg.ClientMetadata{IpAddress: "10.0.0.1"},
		},
		{
			name:               "the city on two lines",
			trustClientHeaders: true,
			remoteAddr:         "10.0.0.1:443",
			headers:            withHeaders(clientHeaders, map[string][]string{"X-Client-Geo-City-Name": {"Stockholm", "Oslo"}}),
			want:               &authenticationPkg.ClientMetadata{IpAddress: "203.0.113.5", IpAddressCountry: "Sweden"},
		},
		{
			name:               "the country on two lines",
			trustClientHeaders: true,
			remoteAddr:         "10.0.0.1:443",
			headers:            withHeaders(clientHeaders, map[string][]string{"X-Client-Geo-Country-Iso-Code": {"SE", "NO"}}),
			want:               &authenticationPkg.ClientMetadata{IpAddress: "203.0.113.5", IpAddressCity: "Stockholm"},
		},
		{
			// vvvp_login: Firebase Hosting replaces X-Forwarded-For with the client's address, and
			// Google's front end appends the edge's, so the client is two entries from the right;
			// nothing sets X-Client-*, so those are the client's, and not trusted.
			name:              "vvvp_login through Firebase Hosting, forged client headers",
			trustForwardedFor: true,
			forwardedForHops:  2,
			remoteAddr:        "169.254.1.1:443",
			headers: withHeaders(clientHeaders, map[string][]string{
				"X-Forwarded-For": {"198.51.100.7,66.249.93.77"},
				"User-Agent":      {"test-agent"},
			}),
			want: &authenticationPkg.ClientMetadata{IpAddress: "198.51.100.7", UserAgent: "test-agent"},
		},
		{
			// The accepted risk: the run.app address reached directly, the caller naming a client of
			// its own, which Google's front end appends the caller's address after, as it appends
			// the edge's after Firebase's entry. Recorded as named, with no location.
			name:              "vvvp_login at run.app directly, a forged X-Forwarded-For",
			trustForwardedFor: true,
			forwardedForHops:  2,
			remoteAddr:        "169.254.1.1:443",
			headers:           withHeaders(clientHeaders, map[string][]string{"X-Forwarded-For": {"192.0.2.21,203.0.113.9"}}),
			want:              &authenticationPkg.ClientMetadata{IpAddress: "192.0.2.21"},
		},
		{
			// The run.app address reached directly with no X-Forwarded-For of its own: the front
			// end's one entry is short of two, so the peer is recorded rather than the caller.
			name:              "vvvp_login at run.app directly, no X-Forwarded-For of its own",
			trustForwardedFor: true,
			forwardedForHops:  2,
			remoteAddr:        "169.254.1.1:443",
			headers:           withHeaders(clientHeaders, map[string][]string{"X-Forwarded-For": {"203.0.113.9"}}),
			want:              &authenticationPkg.ClientMetadata{IpAddress: "169.254.1.1"},
		},
		{
			name:              "through Firebase Hosting, the edges trusted",
			trustForwardedFor: true,
			trustedProxies:    firebaseEdges,
			remoteAddr:        "169.254.1.1:443",
			headers:           withHeaders(clientHeaders, map[string][]string{"X-Forwarded-For": {"198.51.100.7,66.249.93.77"}}),
			want:              &authenticationPkg.ClientMetadata{IpAddress: "198.51.100.7"},
		},
		{
			name:              "at run.app directly, the edges trusted, a forged X-Forwarded-For",
			trustForwardedFor: true,
			trustedProxies:    firebaseEdges,
			remoteAddr:        "169.254.1.1:443",
			headers:           withHeaders(clientHeaders, map[string][]string{"X-Forwarded-For": {"192.0.2.21,203.0.113.9"}}),
			want:              &authenticationPkg.ClientMetadata{IpAddress: "203.0.113.9"},
		},
		{
			name:              "at run.app directly, the edges trusted, a forged chain through an edge",
			trustForwardedFor: true,
			trustedProxies:    firebaseEdges,
			remoteAddr:        "169.254.1.1:443",
			headers:           withHeaders(clientHeaders, map[string][]string{"X-Forwarded-For": {"198.51.100.7,66.249.93.77,203.0.113.9"}}),
			want:              &authenticationPkg.ClientMetadata{IpAddress: "203.0.113.9"},
		},
		{
			name:              "trusted X-Forwarded-For whose last entry names no address",
			trustForwardedFor: true,
			trustedProxies:    firebaseEdges,
			remoteAddr:        "169.254.1.1:443",
			headers:           withHeaders(clientHeaders, map[string][]string{"X-Forwarded-For": {"198.51.100.9, unknown"}}),
			want:              &authenticationPkg.ClientMetadata{IpAddress: "169.254.1.1"},
		},
		{
			name:       "nothing trusted",
			remoteAddr: "203.0.113.7:51234",
			headers:    withHeaders(clientHeaders, map[string][]string{"X-Forwarded-For": {"198.51.100.9"}}),
			want:       &authenticationPkg.ClientMetadata{IpAddress: "203.0.113.7"},
		},
		{
			name: "nothing trusted and no peer",
			want: &authenticationPkg.ClientMetadata{},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var got *authenticationPkg.ClientMetadata
			mux := muxPkg.New(&endpointPkg.Endpoint{
				Path:   "/",
				Method: http.MethodGet,
				Public: true,
				Handler: func(request *http.Request, _ []byte) (*response.Response, *response_error.ResponseError) {
					got = ClientMetadataFromContext(request.Context())
					return &response.Response{StatusCode: http.StatusNoContent}, nil
				},
			})
			mux.TrustForwardedFor = testCase.trustForwardedFor
			mux.ForwardedForHops = testCase.forwardedForHops
			mux.TrustClientHeaders = testCase.trustClientHeaders
			mux.TrustedProxies = testCase.trustedProxies

			recorder := httptest.NewRecorder()
			mux.ServeHTTP(recorder, newClientRequest(t, testCase.remoteAddr, testCase.headers))

			if recorder.Code != http.StatusNoContent {
				t.Fatalf("status: got %d, want %d", recorder.Code, http.StatusNoContent)
			}
			if got == nil {
				t.Fatal("no client metadata")
			}
			if *got != *testCase.want {
				t.Errorf("got %+v, want %+v", *got, *testCase.want)
			}
		})
	}
}

// A context no mux resolved has nothing trusted in it.
func TestClientMetadataFromContext(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		// No HTTP context on the context at all, as for a caller that is not a request.
		noHttpContext bool
		request       *http.Request
		want          *authenticationPkg.ClientMetadata
	}{
		{
			name:          "no http context",
			noHttpContext: true,
		},
		{
			name: "no request",
		},
		{
			name: "an http context no mux resolved",
			request: newClientRequest(t, "203.0.113.7:51234", withHeaders(clientHeaders, map[string][]string{
				"X-Forwarded-For": {"198.51.100.9"},
				"User-Agent":      {"test-agent"},
			})),
			want: &authenticationPkg.ClientMetadata{IpAddress: "203.0.113.7", UserAgent: "test-agent"},
		},
		{
			name:    "a peer that is not an address",
			request: newClientRequest(t, "pipe", clientHeaders),
			want:    &authenticationPkg.ClientMetadata{},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			if !testCase.noHttpContext {
				ctx = context.WithValue(
					ctx,
					muxPkg.MuxHttpContextContextKey,
					&altshiftHttpTypes.HttpContext{Request: testCase.request},
				)
			}

			got := ClientMetadataFromContext(ctx)
			if (got == nil) != (testCase.want == nil) {
				t.Fatalf("got %+v, want %+v", got, testCase.want)
			}
			if got == nil {
				return
			}
			if *got != *testCase.want {
				t.Errorf("got %+v, want %+v", *got, *testCase.want)
			}
		})
	}
}

// A login serving one tenant alone mints every session for that tenant, whatever tenant its
// accounts have -- in its own database they have none -- and a service restricted to the tenant
// admits the sessions it mints, whether at sign-in or at a refresh.
func TestManager_FixedTenant(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)

	const (
		fixedTenantId   = "acme"
		fixedTenantName = "Acme AB"
	)
	withFixedTenant := []session_manager_config.Option{session_manager_config.WithTenant(fixedTenantId, fixedTenantName)}

	testCases := []struct {
		name          string
		options       []session_manager_config.Option
		account       func() *accountPkg.Account
		wantTenantId  string
		wantAdmission bool
	}{
		{
			name:          "the fixed tenant for an account of no tenant",
			options:       withFixedTenant,
			account:       newAccount,
			wantTenantId:  fixedTenantId,
			wantAdmission: true,
		},
		{
			name:          "the fixed tenant over the account's tenant",
			options:       withFixedTenant,
			account:       newAccountWithTenant,
			wantTenantId:  fixedTenantId,
			wantAdmission: true,
		},
		{
			name:         "the account's tenant, without a fixed tenant",
			account:      newAccountWithTenant,
			wantTenantId: "cust-id",
		},
		{
			name:    "no tenant, without a fixed tenant",
			account: newAccount,
		},
	}

	tenantAuthorizer, err := authorizer_request_parser.New(
		signer,
		testIssuer,
		testCookieDomain,
		authorizer_request_parser_config.WithAllowedTenantId(fixedTenantId),
	)
	if err != nil {
		t.Fatalf("authorizer request parser new: %v", err)
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			account := testCase.account()
			authentication := newAuthentication()
			authentication.Account = account

			m := newManager(t, signer, &stubs{account: account, authentication: authentication}, testCase.options...)
			t.Cleanup(func() { _ = m.Db.Close() })

			created, responseError := m.CreateSession(t.Context(), authentication_method.Sso, testEmail, []byte("hash"))
			if responseError != nil {
				t.Fatalf("create session: %+v", responseError)
			}
			var createdToken string
			for _, header := range created.Headers {
				if header.Name != "Set-Cookie" {
					continue
				}
				cookie, err := http.ParseSetCookie(header.Value)
				if err != nil {
					t.Fatalf("parse set cookie: %v", err)
				}
				createdToken = cookie.Value
			}
			if createdToken == "" {
				t.Fatalf("no session cookie in %+v", created.Headers)
			}

			_, mintedToken, responseError := m.MintToken(authentication, authentication_method.Sso, 15*time.Minute)
			if responseError != nil {
				t.Fatalf("mint token: %+v", responseError)
			}

			// A session from before the tenant was fixed, renewed from its cookie by the manager that
			// fixes it.
			earlier := newManager(t, signer, &stubs{account: account, authentication: authentication})
			t.Cleanup(func() { _ = earlier.Db.Close() })
			earlierSession, responseError := earlier.CreateSession(t.Context(), authentication_method.Sso, testEmail, []byte("hash"))
			if responseError != nil {
				t.Fatalf("create earlier session: %+v", responseError)
			}
			renewed, responseError := m.RefreshSession(authentication, parseSessionToken(t, sessionCookieValue(t, earlierSession.Headers)), authentication_method.Refresh, 15*time.Minute)
			if responseError != nil {
				t.Fatalf("refresh session: %+v", responseError)
			}
			renewedToken := sessionCookieValue(t, renewed.Headers)

			for source, token := range map[string]string{"sign-in": createdToken, "device bound refresh": mintedToken, "cookie refresh of an earlier session": renewedToken} {
				request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				if err != nil {
					t.Fatalf("new request: %v", err)
				}
				request.Header.Set("Cookie", "session="+token)

				sessionToken, responseError := tenantAuthorizer.Parse(request)
				if !testCase.wantAdmission {
					if responseError == nil {
						t.Errorf("%s: a session of tenant %q was admitted to tenant %q", source, sessionToken.TenantId, fixedTenantId)
					}
					continue
				}
				if responseError != nil {
					t.Fatalf("%s: parse: %+v", source, responseError)
				}
				if sessionToken.TenantId != testCase.wantTenantId || sessionToken.TenantName != fixedTenantName {
					t.Errorf("%s: tenant %q (%q), want %q (%q)", source, sessionToken.TenantId, sessionToken.TenantName, testCase.wantTenantId, fixedTenantName)
				}
			}

			// What a session of the manager says of its tenant, whichever service reads it.
			_, payload, _, err := altshiftJws.Parse(mintedToken)
			if err != nil {
				t.Fatalf("jws parse: %v", err)
			}
			var claims session_claims.Claims
			if err := json.Unmarshal(payload, &claims); err != nil {
				t.Fatalf("json unmarshal: %v", err)
			}
			parsed, err := session_token.Parse(&claims)
			if err != nil {
				t.Fatalf("session token parse: %v", err)
			}
			if parsed.TenantId != testCase.wantTenantId {
				t.Errorf("tenant id: got %q, want %q", parsed.TenantId, testCase.wantTenantId)
			}
		})
	}
}

// sessionCookieValue is the session token a response sets as its cookie.
func sessionCookieValue(t *testing.T, headers []*response.HeaderEntry) string {
	t.Helper()

	for _, header := range headers {
		if header == nil || header.Name != "Set-Cookie" {
			continue
		}
		cookie, err := http.ParseSetCookie(header.Value)
		if err != nil {
			t.Fatalf("parse set cookie: %v", err)
		}
		if cookie.Value != "" {
			return cookie.Value
		}
	}
	t.Fatalf("no session cookie in %+v", headers)
	return ""
}

// parseSessionToken is the session token as an authorizer reads it from its encoded form.
func parseSessionToken(t *testing.T, encoded string) *session_token.Token {
	t.Helper()

	_, payload, _, err := altshiftJws.Parse(encoded)
	if err != nil {
		t.Fatalf("jws parse: %v", err)
	}
	var claims session_claims.Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}
	parsed, err := session_token.Parse(&claims)
	if err != nil || parsed == nil {
		t.Fatalf("session token parse: %v", err)
	}
	return parsed
}

// A manager recording the details writes them with the authentication, through the insert that
// takes them: the account's address, and the service's method before the provider's. One that does
// not records the authentication as before, and the provider's methods go nowhere.
func TestManager_RecordAuthenticationDetails(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)

	testCases := []struct {
		name            string
		record          bool
		authMethod      string
		providerMethods []string
		wantDetails     *authenticationPkg.Details
	}{
		{
			name:            "recorded, with the provider's methods",
			record:          true,
			authMethod:      authentication_method.Sso,
			providerMethods: []string{"pwd", "MFA", " mfa ", "", "ext"},
			wantDetails:     &authenticationPkg.Details{EmailAddress: testEmail, MethodReferences: []string{"ext", "pwd", "mfa"}},
		},
		{
			name:        "recorded, the service's method alone",
			record:      true,
			authMethod:  authentication_method.MagicLink,
			wantDetails: &authenticationPkg.Details{EmailAddress: testEmail, MethodReferences: []string{"otp"}},
		},
		{name: "not recorded", authMethod: authentication_method.Sso, providerMethods: []string{"pwd", "mfa"}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			account := newAccount()
			authentication := newAuthentication()
			authentication.Account = account
			stubbed := &stubs{account: account, authentication: authentication}

			var recorded []*authenticationPkg.Details
			m := newManager(t, signer, stubbed,
				session_manager_config.WithRecordAuthenticationDetails(testCase.record),
				session_manager_config.WithInsertAuthenticationWithDetails(
					func(_ context.Context, _ string, _ []byte, _ time.Duration, _ *authenticationPkg.ClientMetadata, details *authenticationPkg.Details, _ *sql.DB) (*authenticationPkg.Authentication, error) {
						recorded = append(recorded, details)
						return authentication, nil
					},
				),
			)
			t.Cleanup(func() { _ = m.Db.Close() })

			// The address signed in with, in another case than the account's, is not what is recorded.
			if _, responseError := m.CreateSession(t.Context(), testCase.authMethod, strings.ToUpper(testEmail), []byte("hash"), testCase.providerMethods...); responseError != nil {
				t.Fatalf("%s: create session: %+v", testCase.name, responseError)
			}

			if testCase.wantDetails == nil {
				if len(recorded) != 0 || stubbed.insertedAuth != 1 {
					t.Errorf("%s: recorded %+v, inserted %d without, want one insert without", testCase.name, recorded, stubbed.insertedAuth)
				}
				return
			}
			if stubbed.insertedAuth != 0 || len(recorded) != 1 || recorded[0] == nil {
				t.Fatalf("%s: recorded %+v, inserted %d without, want one insert with the details", testCase.name, recorded, stubbed.insertedAuth)
			}
			if got := recorded[0]; got.EmailAddress != testCase.wantDetails.EmailAddress || !slices.Equal(got.MethodReferences, testCase.wantDetails.MethodReferences) {
				t.Errorf("%s: recorded %+v, want %+v", testCase.name, got, testCase.wantDetails)
			}
		})
	}
}

// TestManager_ClearingHeaders covers what a response ending the browser's session carries: every
// cookie of the site cleared by default, and with ClearOwnCookie the manager's cookie alone expired,
// on the paths the manager refuses a session on as well as asked for directly.
func TestManager_ClearingHeaders(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)

	clearsSite := func(headers []*response.HeaderEntry) bool {
		return slices.ContainsFunc(headers, func(header *response.HeaderEntry) bool {
			return header != nil && header.Name == clearSiteDataHeaderName && header.Value == clearSiteDataCookies
		})
	}
	// expiresOwn reports whether the headers expire the cookie of the name on testCookieDomain.
	expiresOwn := func(headers []*response.HeaderEntry, name string) bool {
		return slices.ContainsFunc(headers, func(header *response.HeaderEntry) bool {
			if header == nil || header.Name != setCookieHeaderName {
				return false
			}
			cookie, err := http.ParseSetCookie(header.Value)
			return err == nil && cookie != nil && cookie.Name == name && cookie.Domain == testCookieDomain &&
				cookie.Value == "" && cookie.MaxAge < 0
		})
	}

	testCases := []struct {
		name string
		// options make the manager; unnamed, with New's defaults.
		options []session_manager_config.Option
		// unnamed clears the manager's cookie name after New, as a Manager made by hand may have it.
		unnamed       bool
		wantOwnCookie string
	}{
		{name: "by default"},
		{name: "its own cookie", options: []session_manager_config.Option{session_manager_config.WithClearOwnCookie(true)}, wantOwnCookie: "session"},
		{
			name: "its own cookie, of another name",
			options: []session_manager_config.Option{
				session_manager_config.WithClearOwnCookie(true),
				session_manager_config.WithCookieName("tenant_session"),
			},
			wantOwnCookie: "tenant_session",
		},
		{name: "its own cookie, of no name", options: []session_manager_config.Option{session_manager_config.WithClearOwnCookie(true)}, unnamed: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			now := time.Now()
			authentication := newAuthentication()
			authentication.CreatedAt = new(now.Add(-20 * 24 * time.Hour))
			authentication.ExpiresAt = new(now.Add(10 * 24 * time.Hour))
			authentication.SessionExpiresAt = new(now.Add(-8 * 24 * time.Hour))

			m := newManager(t, signer, &stubs{account: newAccount(), authentication: authentication}, testCase.options...)
			defer m.Db.Close()
			m.IdleDuration = 7 * 24 * time.Hour
			if testCase.unnamed {
				m.CookieName = ""
			}

			// An idle session is one of the paths the manager drops the session on.
			_, respErr := m.MintSession(authentication, authentication_method.Dbsc, 15*time.Minute)
			if respErr == nil {
				t.Fatalf("%s: an idle session was minted a token", testCase.name)
			}

			for label, headers := range map[string][]*response.HeaderEntry{
				"asked for":         m.ClearingHeaders(),
				"refusing the idle": respErr.Headers,
			} {
				if wantOwn := testCase.wantOwnCookie; wantOwn != "" {
					if !expiresOwn(headers, wantOwn) || clearsSite(headers) {
						t.Errorf("%s, %s: headers %+v, want %s alone expired", testCase.name, label, headers, wantOwn)
					}
					continue
				}
				if !clearsSite(headers) || len(headers) != 1 {
					t.Errorf("%s, %s: headers %+v, want the site's cookies cleared", testCase.name, label, headers)
				}
			}
		})
	}
}

// A sign-in by an address with no account is answered by the service's function where it gives one,
// handed the sign-in as it was made, and refused as before where it does not; an account, locked or
// not, and a fault finding one, never reach it.
func TestManager_UnknownAddressSignIn(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)
	lockedAccount := newAccount()
	lockedAccount.Locked = true
	answer := &response.Response{Headers: []*response.HeaderEntry{{Name: "Set-Cookie", Value: "hand-off=a"}}}
	refusal := &response_error.ResponseError{ProblemDetail: problem_detail.New(http.StatusForbidden, problem_detail_config.WithDetail("Not a member."))}

	testCases := []struct {
		name      string
		stubs     *stubs
		unset     bool
		returnUrl string
		hookError *response_error.ResponseError
		// wantHanded is what the function is handed; nil where it is not to be called.
		wantHanded *session_manager_config.SignIn
		wantStatus int
		wantDetail string
		// wantAnswer is the function's answer passed on as it is.
		wantAnswer bool
		wantServer bool
	}{
		{
			name: "no account", stubs: &stubs{selectErr: sql.ErrNoRows}, returnUrl: "https://login.example.test/oauth/authorize?client_id=a",
			wantHanded: &session_manager_config.SignIn{
				Method: authentication_method.Sso, EmailAddress: testEmail, IdTokenHash: []byte("hash"),
				MethodReferences: []string{"ext", "mfa"}, ReturnUrl: "https://login.example.test/oauth/authorize?client_id=a",
			},
			wantAnswer: true,
		},
		{
			name: "no account, and no return address", stubs: &stubs{selectErr: sql.ErrNoRows},
			wantHanded: &session_manager_config.SignIn{
				Method: authentication_method.Sso, EmailAddress: testEmail, IdTokenHash: []byte("hash"), MethodReferences: []string{"ext", "mfa"},
			},
			wantAnswer: true,
		},
		{
			name: "no account, refused by the function", stubs: &stubs{selectErr: sql.ErrNoRows}, hookError: refusal,
			wantHanded: &session_manager_config.SignIn{
				Method: authentication_method.Sso, EmailAddress: testEmail, IdTokenHash: []byte("hash"), MethodReferences: []string{"ext", "mfa"},
			},
			wantStatus: http.StatusForbidden, wantDetail: "Not a member.",
		},
		{
			name: "no account, and no function", stubs: &stubs{selectErr: sql.ErrNoRows}, unset: true,
			wantStatus: http.StatusForbidden, wantDetail: "The email address is not associated with an account.",
		},
		{
			name: "a locked account", stubs: &stubs{account: lockedAccount, authentication: newAuthentication()},
			wantStatus: http.StatusForbidden, wantDetail: "The account is locked.",
		},
		{name: "a fault finding the account", stubs: &stubs{selectErr: errTestSelect}, wantServer: true},
		{name: "an account", stubs: &stubs{account: newAccount(), authentication: newAuthentication()}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var handed []*session_manager_config.SignIn
			var options []session_manager_config.Option
			if !testCase.unset {
				options = append(options, session_manager_config.WithUnknownAddressSignIn(
					func(_ context.Context, signIn *session_manager_config.SignIn) (*response.Response, *response_error.ResponseError) {
						handed = append(handed, signIn)
						if testCase.hookError != nil {
							return nil, testCase.hookError
						}
						return answer, nil
					},
				))
			}
			m := newManager(t, signer, testCase.stubs, options...)
			t.Cleanup(func() { _ = m.Db.Close() })

			ctx := t.Context()
			if testCase.returnUrl != "" {
				ctx = ContextWithReturnUrl(ctx, testCase.returnUrl)
			}
			idTokenHash := []byte("hash")
			got, responseError := m.CreateSession(ctx, authentication_method.Sso, testEmail, idTokenHash, "MFA")
			// What the function was handed is its own, whatever the caller does with its slice after.
			idTokenHash[0] = 'X'

			if testCase.wantHanded == nil {
				if len(handed) != 0 {
					t.Errorf("%s: the function was handed %+v", testCase.name, handed)
				}
			} else if len(handed) != 1 || handed[0] == nil || !reflect.DeepEqual(handed[0], testCase.wantHanded) {
				t.Errorf("%s: handed %+v, want %+v", testCase.name, handed, testCase.wantHanded)
			}
			if testCase.wantHanded != nil && testCase.stubs.insertedAuth != 0 {
				t.Errorf("%s: an authentication was inserted", testCase.name)
			}

			switch {
			case testCase.wantServer:
				if responseError == nil || responseError.ServerError == nil {
					t.Errorf("%s: %+v, %+v, want a server error", testCase.name, got, responseError)
				}
			case testCase.wantStatus != 0:
				if responseError == nil || responseError.ProblemDetail == nil || responseError.ProblemDetail.Status != testCase.wantStatus ||
					responseError.ProblemDetail.Detail != testCase.wantDetail {
					t.Errorf("%s: %+v, want %d %q", testCase.name, responseError, testCase.wantStatus, testCase.wantDetail)
				}
			case testCase.wantAnswer:
				if responseError != nil || got != answer {
					t.Errorf("%s: %+v, %+v, want the function's answer", testCase.name, got, responseError)
				}
			default:
				if responseError != nil || got == nil || got == answer || testCase.stubs.insertedAuth != 1 {
					t.Errorf("%s: %+v, %+v, want a session", testCase.name, got, responseError)
				}
			}
		})
	}
}

// Every account's sign-in answers with the headers WithSignInHeaders gives, after the session's
// own, each a copy of its own; a sign-in by an address with no account has the function's answer
// alone.
func TestManager_SignInHeaders(t *testing.T) {
	t.Parallel()

	signer := newTestSigner(t)
	cleared := &response.HeaderEntry{Name: "Set-Cookie", Value: "__Host-handoff=; Max-Age=0"}
	answer := &response.Response{Headers: []*response.HeaderEntry{{Name: "Set-Cookie", Value: "hand-off=a"}}}

	testCases := []struct {
		name        string
		stubs       *stubs
		unset       bool
		wantCleared bool
	}{
		{name: "an account", stubs: &stubs{account: newAccount(), authentication: newAuthentication()}, wantCleared: true},
		{name: "an account, and no headers", stubs: &stubs{account: newAccount(), authentication: newAuthentication()}, unset: true},
		{name: "no account", stubs: &stubs{selectErr: sql.ErrNoRows}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			options := []session_manager_config.Option{
				session_manager_config.WithUnknownAddressSignIn(
					func(context.Context, *session_manager_config.SignIn) (*response.Response, *response_error.ResponseError) {
						return answer, nil
					},
				),
			}
			if !testCase.unset {
				options = append(options, session_manager_config.WithSignInHeaders(cleared, nil))
			}
			m := newManager(t, signer, testCase.stubs, options...)
			t.Cleanup(func() { _ = m.Db.Close() })

			got, responseError := m.CreateSession(t.Context(), authentication_method.Sso, testEmail, []byte("hash"))
			if responseError != nil || got == nil {
				t.Fatalf("%s: %+v, %+v", testCase.name, got, responseError)
			}

			var found []*response.HeaderEntry
			for _, header := range got.Headers {
				if header != nil && header.Value == cleared.Value {
					found = append(found, header)
				}
			}
			if !testCase.wantCleared {
				if len(found) != 0 {
					t.Errorf("%s: headers %+v, want none of the sign-in headers", testCase.name, got.Headers)
				}
				return
			}
			if len(found) != 1 || got.Headers[len(got.Headers)-1] != found[0] {
				t.Fatalf("%s: headers %+v, want the sign-in header once, last", testCase.name, got.Headers)
			}
			if !strings.HasPrefix(got.Headers[0].Value, m.CookieName+"=") {
				t.Errorf("%s: first header %+v, want the session cookie", testCase.name, got.Headers[0])
			}
			if found[0] == cleared {
				t.Errorf("%s: the configured header itself, not a copy", testCase.name)
			}
		})
	}
}
