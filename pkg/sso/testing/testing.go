package testing

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"sync"
	"time"

	databaseErrors "github.com/altshiftab/authentication_go/pkg/database/errors"
	accountPkg "github.com/altshiftab/authentication_go/pkg/database/types/account"
	authenticationPkg "github.com/altshiftab/authentication_go/pkg/database/types/authentication"
	loginTesting "github.com/altshiftab/authentication_go/pkg/session/testing"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager/session_manager_config"
	"github.com/altshiftab/authentication_go/pkg/sso/errors"
	"github.com/altshiftab/authentication_go/pkg/sso/nonce"
	"github.com/altshiftab/authentication_go/pkg/sso/types/provider_claims"
	altshiftCryptoEcdsa "github.com/altshiftab/utils_go/pkg/crypto/ecdsa"
	altshiftCryptoEddsa "github.com/altshiftab/utils_go/pkg/crypto/eddsa"
	altshiftSqlTesting "github.com/altshiftab/utils_go/pkg/database/sql/testing"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/endpoint"
	muxRespnose "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	"github.com/altshiftab/utils_go/pkg/http/types/http_context_extractor"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwk/types/key"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwk/types/key/ec"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwk/types/key_handler"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwk/types/key_set"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/authenticator"
	altshiftJwtToken "github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/token"
	altshiftLog "github.com/altshiftab/utils_go/pkg/log"
	altshiftContextLogger "github.com/altshiftab/utils_go/pkg/log/context_logger"
	altshiftOauth2Config "github.com/altshiftab/utils_go/pkg/oauth2/types/config"
	altshiftOauth2Endpoint "github.com/altshiftab/utils_go/pkg/oauth2/types/endpoint"
)

const (
	RedirectUrl = "https://example.com/redirect"
	State       = "test-state"
	OauthCode   = "test-code"
	OauthFlowId = "0f8b1c3e-5a2d-4e7b-9c61-3d4f2a8e7b90"

	Domain           = "example.com"
	EmailAddress     = "test@example.com"
	KeyId            = "test-key-id"
	Role             = "test-role"
	AccountId        = "test-account-id"
	AuthenticationId = "test-authentication-id"
	Subject          = "test-provider-subject"

	OauthErrorCode                  = "oauth_error"
	OauthStrongAuthenticationCode   = "strong_authentication"
	OauthOrganizationCode           = "organization"
	Organization                    = "example-organization"
	OauthSkipIdTokenCode            = "skip_id_token"
	OauthInvalidIdTokenCode         = "invalid_id_token"
	OauthUnverifiedEmailAddressCode = "unverified_email_address"
	OauthEmptyEmailAddressCode      = "empty_email_address"
	OauthUnverifiedEmailDomainCode  = "unverified_email_domain"
	OauthUnreadableEmailDomainCode  = "unreadable_email_domain"
	// The ID token carries the nonce derived from the verifier the token request sent, as a
	// provider asked for one writes it back.
	OauthNonceCode = "nonce"
	// The ID token carries the nonce of another sign-in.
	OauthForeignNonceCode = "foreign_nonce"
	// The ID token carries a nonce that is not a string.
	OauthUnreadableNonceCode = "unreadable_nonce"
	// The ID token expired a minute ago.
	OauthExpiredIdTokenCode = "expired_id_token"

	// ProviderIssuer is the "iss" of every ID token the provider issues, and ClientId its "aud" and
	// the client id of the OAuth config SetUp returns.
	ProviderIssuer = "aux"
	ClientId       = "test-client"
	// CodeVerifier is a flow's PKCE code verifier, which the provider derives a nonce from.
	CodeVerifier = "test-code-verifier-0123456789-0123456789-0123456789"

	JwksPath  = "/.well-known/jwks.json"
	TokenPath = "/oauth/token" //nolint:gosec // G101: a path, not a credential.
)

const contentTypeHeaderName = "Content-Type"

var (
	testAccount = &accountPkg.Account{Id: AccountId, EmailAddress: EmailAddress, Roles: []string{Role}}
)

type ProviderClaims struct {
	EmailAddress string   `json:"email_address"`
	Verified     bool     `json:"verified"`
	Amr          []string `json:"amr,omitzero"`
	Organization string   `json:"organization,omitzero"`
	Sub          string   `json:"sub,omitzero"`
	// XmsEdov stands in for Microsoft's claim of the same name, so that the callback's logging of
	// it is tested through a token.
	XmsEdov *provider_claims.OptionalFlag `json:"xms_edov,omitzero"`
}

func (c *ProviderClaims) EmailDomainOwnerVerified() string {
	return c.XmsEdov.State()
}

func (c *ProviderClaims) Subject() string {
	return c.Sub
}

func (c *ProviderClaims) OrganizationIdentifier() string {
	return c.Organization
}

func (c *ProviderClaims) AuthenticationContext() *provider_claims.AuthenticationContext {
	return &provider_claims.AuthenticationContext{MethodReferences: c.Amr}
}

func (c *ProviderClaims) VerifiedEmailAddress() (string, error) {
	if !c.Verified {
		return "", errors.ErrForbiddenUser
	}
	return c.EmailAddress, nil
}

func SetUp() (*session_manager.Manager, *authenticator.AuthenticatorWithKeyHandler, *altshiftOauth2Config.Config, *altshiftCryptoEcdsa.Method) {
	httpContextExtractor := http_context_extractor.New()
	slog.SetDefault(
		altshiftContextLogger.New(
			slog.NewJSONHandler(
				os.Stdout,
				&slog.HandlerOptions{Level: slog.LevelInfo},
			),
			&altshiftLog.ErrorContextExtractor{
				ContextExtractors: []altshiftLog.ContextExtractor{
					httpContextExtractor,
				},
			},
			httpContextExtractor,
		),
	)

	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(fmt.Errorf("ed25519 generate key: %w", err))
	}
	sessionMethod := &altshiftCryptoEddsa.Method{PrivateKey: privateKey, PublicKey: publicKey}

	db := altshiftSqlTesting.NewDb()
	var usedIdTokenHashes sync.Map
	sessionManager, err := session_manager.New(
		sessionMethod,
		db,
		loginTesting.Issuer,
		loginTesting.RegisteredDomain,
		session_manager_config.WithSelectEmailAddressAccount(
			func(ctx context.Context, emailAddress string, database *sql.DB) (*accountPkg.Account, error) {
				return testAccount, nil
			},
		),
		session_manager_config.WithInsertAuthentication(
			func(ctx context.Context, accountId string, idTokenHash []byte, expirationDuration time.Duration, metadata *authenticationPkg.ClientMetadata, database *sql.DB) (*authenticationPkg.Authentication, error) {
				if len(idTokenHash) > 0 {
					if _, loaded := usedIdTokenHashes.LoadOrStore(string(idTokenHash), struct{}{}); loaded {
						return nil, databaseErrors.ErrIdTokenAlreadyUsed
					}
				}

				createdAt := time.Now()
				expiresAt := createdAt.Add(expirationDuration)

				return &authenticationPkg.Authentication{
					Id:        AuthenticationId,
					Account:   testAccount,
					CreatedAt: &createdAt,
					ExpiresAt: &expiresAt,
				}, nil
			},
		),
		session_manager_config.WithInsertDbscChallenge(
			func(ctx context.Context, challenge string, authenticationId string, expirationDuration time.Duration, db *sql.DB) error {
				return nil
			},
		),
	)
	if err != nil {
		panic(fmt.Errorf("session manager new: %w", err))
	}

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(fmt.Errorf("ecdsa generate key: %w", err))
	}

	idTokenMethod, err := altshiftCryptoEcdsa.New(ecdsaKey, &ecdsaKey.PublicKey)
	if err != nil {
		panic(fmt.Errorf("ecdsa new: %w", err))
	}
	if idTokenMethod == nil {
		panic(nil_error.New("id token method"))
	}

	ecKey, err := ec.NewFromPublicKey(&ecdsaKey.PublicKey)
	if err != nil {
		panic(fmt.Errorf("ec new from public key: %w", err))
	}

	keySetData, err := json.Marshal(
		key_set.KeySet{
			Keys: []*key.Key{
				{
					Alg:      "ES256",
					Kty:      "EC",
					Kid:      KeyId,
					Use:      "sig",
					Material: ecKey,
				},
			},
		},
	)
	if err != nil {
		panic(fmt.Errorf("json marshal (key set): %w", err))
	}

	auxMux := &muxPkg.Mux{}
	auxMux.Add(
		&endpoint.Endpoint{
			Path:   "/.well-known/jwks.json",
			Method: http.MethodGet,
			Public: true,
			Handler: func(request *http.Request, i []byte) (*muxRespnose.Response, *response_error.ResponseError) {
				return &muxRespnose.Response{
					Headers: []*muxRespnose.HeaderEntry{
						{
							Name:  contentTypeHeaderName,
							Value: "application/json; charset=UTF-8",
						},
						{
							Name:  "Expires",
							Value: time.Now().Add(time.Hour * 24).Format(time.RFC1123),
						},
					},
					Body: keySetData,
				}, nil
			},
		},
		&endpoint.Endpoint{
			Path:   TokenPath,
			Method: http.MethodPost,
			Public: true,
			Handler: func(request *http.Request, body []byte) (*muxRespnose.Response, *response_error.ResponseError) {
				values, err := url.ParseQuery(string(body))
				if err != nil {
					panic(altshiftErrors.New(fmt.Errorf("url parse query: %w", err), body))
				}

				inputCode := values.Get("code")

				if inputCode == OauthErrorCode {
					return &muxRespnose.Response{
						Headers: []*muxRespnose.HeaderEntry{
							{
								Name:  contentTypeHeaderName,
								Value: "application/json; charset=UTF-8",
							},
						},
						Body: []byte(`{"error": "invalid_grant", "error_description": "invalid code"}`),
					}, nil
				}

				responseMap := map[string]any{
					"access_token": "at",
					"token_type":   "Bearer",
					"expires_in":   3600,
				}

				if inputCode != OauthSkipIdTokenCode {
					var tokenString string

					if inputCode == OauthInvalidIdTokenCode {
						tokenString = "invalid-id-token"
					} else {
						tokenPayload := map[string]any{
							"iss":      ProviderIssuer,
							"aud":      ClientId,
							"iat":      time.Now().Add(-1 * time.Minute).Unix(),
							"nbf":      time.Now().Add(-1 * time.Minute).Unix(),
							"exp":      time.Now().Add(10 * time.Minute).Unix(),
							"verified": inputCode != OauthUnverifiedEmailAddressCode,
						}

						var tokenEmailAddress string
						if inputCode != OauthEmptyEmailAddressCode {
							tokenEmailAddress = EmailAddress
						}
						tokenPayload["email_address"] = tokenEmailAddress
						tokenPayload["sub"] = Subject

						// Providers state the methods used only when asked, so the default token
						// carries none: that is the case a multi-factor requirement must refuse.
						if inputCode == OauthStrongAuthenticationCode {
							tokenPayload["amr"] = []string{"pwd", "mfa"}
							tokenPayload["xms_edov"] = true
						}

						// An address in a domain the account's organization has not verified.
						if inputCode == OauthUnverifiedEmailDomainCode {
							tokenPayload["xms_edov"] = false
						}

						// The claim in a form not understood.
						if inputCode == OauthUnreadableEmailDomainCode {
							tokenPayload["xms_edov"] = "maybe"
						}

						// An account with no organization carries no identifier, which is the
						// consumer account case.
						if inputCode == OauthOrganizationCode {
							tokenPayload["organization"] = Organization
						}
						if inputCode == OauthNonceCode {
							tokenPayload["nonce"] = nonce.FromCodeVerifier(values.Get("code_verifier"))
						}
						if inputCode == OauthForeignNonceCode {
							tokenPayload["nonce"] = nonce.FromCodeVerifier("another sign-in's code verifier")
						}
						if inputCode == OauthUnreadableNonceCode {
							tokenPayload["nonce"] = 42
						}
						if inputCode == OauthExpiredIdTokenCode {
							tokenPayload["exp"] = time.Now().Add(-1 * time.Minute).Unix()
						}

						token := altshiftJwtToken.Token{
							Header: map[string]any{
								"typ": "JWT",
								"kid": KeyId,
							},
							Payload: tokenPayload,
						}
						tokenString, err = token.Encode(idTokenMethod)
						if err != nil {
							panic(altshiftErrors.New(fmt.Errorf("token encode: %w", err), token, idTokenMethod))
						}
					}

					responseMap["id_token"] = tokenString
				}

				responseData, err := json.Marshal(responseMap)
				if err != nil {
					return nil, &response_error.ResponseError{
						ServerError: altshiftErrors.New(
							fmt.Errorf("json marshal (response data): %w", err),
							responseMap,
						),
					}
				}

				return &muxRespnose.Response{
					Headers: []*muxRespnose.HeaderEntry{{Name: contentTypeHeaderName, Value: "application/json"}},
					Body:    responseData,
				}, nil
			},
		},
	)
	auxHttpServer := httptest.NewServer(auxMux)

	auxUrl, err := url.Parse(auxHttpServer.URL)
	if err != nil {
		panic(fmt.Errorf("url parse: %w", err))
	}
	jwksURL := auxUrl.JoinPath(JwksPath)
	keyHandler, err := key_handler.New(jwksURL)
	if err != nil {
		panic(fmt.Errorf("key handler new: %w", err))
	}

	oauthConfig := &altshiftOauth2Config.Config{
		ClientID:     ClientId,
		ClientSecret: "test-secret",
		Endpoint: altshiftOauth2Endpoint.Endpoint{
			TokenURL: auxUrl.JoinPath(TokenPath).String(),
		},
		Scopes: []string{"openid", "email"},
	}

	idTokenAuthenticator, err := authenticator.NewWithKeyHandler(keyHandler)
	if err != nil {
		panic(fmt.Errorf("authenticator new with key handler: %w", err))
	}

	return sessionManager, idTokenAuthenticator, oauthConfig, idTokenMethod
}

// Recorder is a session manager of SetUp's kind that records the details of every sign-in, with
// what it has recorded.
type Recorder struct {
	Manager *session_manager.Manager

	mutex    sync.Mutex
	recorded []*authenticationPkg.Details
}

// Recorded is what the manager has recorded so far.
func (r *Recorder) Recorded() []*authenticationPkg.Details {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	return slices.Clone(r.recorded)
}

// NewRecorder is a manager with the signer, database, issuer and domain of the one SetUp made, that
// signs in its account and records the details of each sign-in.
func NewRecorder(base *session_manager.Manager) (*Recorder, error) {
	if base == nil {
		return nil, nil_error.New("session manager")
	}

	recorder := &Recorder{}
	manager, err := session_manager.New(
		base.Signer,
		base.Db,
		base.Issuer,
		base.CookieDomain,
		session_manager_config.WithSelectEmailAddressAccount(
			func(context.Context, string, *sql.DB) (*accountPkg.Account, error) {
				return testAccount, nil
			},
		),
		session_manager_config.WithRecordAuthenticationDetails(true),
		session_manager_config.WithInsertAuthenticationWithDetails(
			func(_ context.Context, _ string, _ []byte, expirationDuration time.Duration, _ *authenticationPkg.ClientMetadata, details *authenticationPkg.Details, _ *sql.DB) (*authenticationPkg.Authentication, error) {
				recorder.mutex.Lock()
				recorder.recorded = append(recorder.recorded, details)
				recorder.mutex.Unlock()

				createdAt := time.Now()
				expiresAt := createdAt.Add(expirationDuration)
				return &authenticationPkg.Authentication{Id: AuthenticationId, Account: testAccount, CreatedAt: &createdAt, ExpiresAt: &expiresAt}, nil
			},
		),
		session_manager_config.WithInsertDbscChallenge(
			func(context.Context, string, string, time.Duration, *sql.DB) error {
				return nil
			},
		),
	)
	if err != nil {
		return nil, fmt.Errorf("session manager new: %w", err)
	}
	recorder.Manager = manager

	return recorder, nil
}

// UnknownAddressSignInHeader is the header an UnknownAddressRecorder's manager answers a sign-in with,
// in place of a session.
const UnknownAddressSignInHeader = "X-Test-Unknown-Address-Sign-In"

// UnknownAddressRecorder is a session manager that knows no account, and answers every sign-in
// through session_manager_config.WithUnknownAddressSignIn, recording what it was handed.
type UnknownAddressRecorder struct {
	Manager *session_manager.Manager

	mutex    sync.Mutex
	recorded []*session_manager_config.SignIn
}

// Recorded is what the manager has been handed so far.
func (r *UnknownAddressRecorder) Recorded() []*session_manager_config.SignIn {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	return slices.Clone(r.recorded)
}

// NewUnknownAddressRecorder is a manager with the signer, database, issuer and domain of the one
// SetUp made, that finds no account for any address and answers each sign-in with the header
// UnknownAddressSignInHeader alone.
func NewUnknownAddressRecorder(base *session_manager.Manager) (*UnknownAddressRecorder, error) {
	if base == nil {
		return nil, nil_error.New("session manager")
	}

	recorder := &UnknownAddressRecorder{}
	manager, err := NewUnknownAddressManager(
		base,
		func(_ context.Context, signIn *session_manager_config.SignIn) (*muxRespnose.Response, *response_error.ResponseError) {
			recorder.mutex.Lock()
			recorder.recorded = append(recorder.recorded, signIn)
			recorder.mutex.Unlock()

			return &muxRespnose.Response{Headers: []*muxRespnose.HeaderEntry{{Name: UnknownAddressSignInHeader, Value: "answered"}}}, nil
		},
	)
	if err != nil {
		return nil, err
	}
	recorder.Manager = manager

	return recorder, nil
}

// NewUnknownAddressManager is a manager with the signer, database, issuer and domain of the one
// SetUp made, that finds no account for any address and answers each sign-in with the hook.
func NewUnknownAddressManager(
	base *session_manager.Manager,
	unknownAddressSignIn session_manager_config.UnknownAddressSignIn,
) (*session_manager.Manager, error) {
	if base == nil {
		return nil, nil_error.New("session manager")
	}
	if unknownAddressSignIn == nil {
		return nil, nil_error.New("unknown address sign-in")
	}

	manager, err := session_manager.New(
		base.Signer,
		base.Db,
		base.Issuer,
		base.CookieDomain,
		session_manager_config.WithSelectEmailAddressAccount(
			func(context.Context, string, *sql.DB) (*accountPkg.Account, error) {
				return nil, sql.ErrNoRows
			},
		),
		session_manager_config.WithUnknownAddressSignIn(unknownAddressSignIn),
	)
	if err != nil {
		return nil, fmt.Errorf("session manager new: %w", err)
	}

	return manager, nil
}
