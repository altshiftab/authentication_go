package session_manager

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	databaseErrors "github.com/altshiftab/authentication_go/pkg/database/errors"
	accountPkg "github.com/altshiftab/authentication_go/pkg/database/types/account"
	authenticationPkg "github.com/altshiftab/authentication_go/pkg/database/types/authentication"
	"github.com/altshiftab/authentication_go/pkg/session"
	sessionErrors "github.com/altshiftab/authentication_go/pkg/session/errors"
	"github.com/altshiftab/authentication_go/pkg/session/types/authentication_method"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_cookie"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_cookie/session_cookie_config"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager/mint_token_config"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_manager/session_manager_config"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_token"
	"github.com/altshiftab/authentication_go/pkg/session/types/tenant"
	altshiftCryptoInterfaces "github.com/altshiftab/utils_go/pkg/crypto/interfaces"
	altshiftDatabase "github.com/altshiftab/utils_go/pkg/database"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	muxPkg "github.com/altshiftab/utils_go/pkg/http/mux"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/forwarded_headers"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	altshiftHttpTypes "github.com/altshiftab/utils_go/pkg/http/types"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail/problem_detail_config"
	"github.com/altshiftab/utils_go/pkg/iso3166"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claim_strings"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claims/registered_claims"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/claims/session_claims"
	"github.com/altshiftab/utils_go/pkg/json/jose/jwt/types/numeric_date"
	altshiftTime "github.com/altshiftab/utils_go/pkg/time"
	"github.com/altshiftab/utils_go/pkg/utils"
)

const (
	setCookieHeaderName     = "Set-Cookie"
	clearSiteDataHeaderName = "Clear-Site-Data"
	clearSiteDataCookies    = `"cookies"`
)

type Manager struct {
	Signer       altshiftCryptoInterfaces.NamedSigner
	Issuer       string
	CookieDomain string
	Db           *sql.DB

	CookieName             string
	InitialSessionDuration time.Duration
	AuthenticationDuration time.Duration
	IdleDuration           time.Duration
	DbscChallengeDuration  time.Duration
	DbscRegisterPath       string
	DbscAlgs               []string
	SessionCookieOptions   []session_cookie_config.Option
	// ClearOwnCookie has the responses that end this browser's session expire CookieName alone,
	// rather than clear every cookie of the site; see session_manager_config.WithClearOwnCookie.
	ClearOwnCookie bool
	// Tenant is the tenant every session is minted for, where the service fixes one; nil takes each
	// account's tenant.
	Tenant *tenant.Tenant
	// RecordAuthenticationDetails records the details of each sign-in with its authentication; see
	// session_manager_config.WithRecordAuthenticationDetails.
	RecordAuthenticationDetails bool

	selectEmailAddressAccount       func(ctx context.Context, emailAddress string, database *sql.DB) (*accountPkg.Account, error)
	insertAuthentication            func(ctx context.Context, accountId string, idTokenHash []byte, expirationDuration time.Duration, metadata *authenticationPkg.ClientMetadata, database *sql.DB) (*authenticationPkg.Authentication, error)
	insertAuthenticationWithDetails func(ctx context.Context, accountId string, idTokenHash []byte, expirationDuration time.Duration, metadata *authenticationPkg.ClientMetadata, details *authenticationPkg.Details, database *sql.DB) (*authenticationPkg.Authentication, error)
	insertDbscChallenge             func(ctx context.Context, challenge string, authenticationId string, expirationDuration time.Duration, db *sql.DB) error
	unknownAddressSignIn            session_manager_config.UnknownAddressSignIn
	signInHeaders                   []*response.HeaderEntry
}

// returnUrlContextKey is where ContextWithReturnUrl keeps the address.
type returnUrlContextKey struct{}

// ContextWithReturnUrl is ctx carrying where the user goes once signed in, for a sign-in by an
// address with no account to be answered knowing it; see session_manager_config.SignIn.ReturnUrl.
// The sign-in endpoints put it there before CreateSession, and the magic-link endpoint before it
// asks whether a link may be sent.
func ContextWithReturnUrl(ctx context.Context, returnUrl string) context.Context {
	return context.WithValue(ctx, returnUrlContextKey{}, returnUrl)
}

// ReturnUrlFromContext is the address ContextWithReturnUrl put on ctx, or empty.
func ReturnUrlFromContext(ctx context.Context) string {
	returnUrl, _ := ctx.Value(returnUrlContextKey{}).(string)
	return returnUrl
}

// SignInOutcome is what became of a sign-in CreateSession was asked for, for the sign-in endpoint
// to say in its log.
type SignInOutcome struct {
	// Accountless is a sign-in by an address with no account, answered by the hook for one (see
	// session_manager_config.WithUnknownAddressSignIn): no session, authentication or account was
	// made or found.
	Accountless bool
}

// signInOutcomeContextKey is where ContextWithSignInOutcome keeps the outcome.
type signInOutcomeContextKey struct{}

// ContextWithSignInOutcome is ctx carrying an outcome for CreateSession to fill in, and the outcome.
func ContextWithSignInOutcome(ctx context.Context) (context.Context, *SignInOutcome) {
	outcome := &SignInOutcome{}
	return context.WithValue(ctx, signInOutcomeContextKey{}, outcome), outcome
}

func signInOutcomeFromContext(ctx context.Context) *SignInOutcome {
	outcome, _ := ctx.Value(signInOutcomeContextKey{}).(*SignInOutcome)
	return outcome
}

// ClientMetadataFromContext derives the client information persisted with an authentication from
// the HTTP context the mux carries on ctx.
//
// The address is the one the mux resolved as the request arrived, from the headers the service's
// options tell it to trust -- X-Client-Ip-Address as a load balancer that sets it sent it
// (WithTrustClientHeaders), or X-Forwarded-For read from the right, the entry the hops count and
// past the trusted proxies, where the proxy directly in front appends to it, as Google's front end
// in front of Cloud Run does (WithTrustForwardedFor, WithForwardedForHops, WithTrustedProxies) --
// and otherwise the connection's peer. Behind Firebase Hosting with the hops at 2 and no trusted
// proxies, a request sent to the run.app address directly records whatever address it names. No header is
// read for it here: what the request says of its own client is the client's to write unless
// something in front replaced it, and the service's options are where it says what is in front of
// it.
//
// The city and the country come from the load balancer's X-Client-Geo-City-Name and
// X-Client-Geo-Country-Iso-Code only where the address came from X-Client-Ip-Address, which the HTTP
// context says (TrustClientHeaders), and each only where it is on one line; they are left empty
// otherwise.
//
// An HTTP context that no mux resolved has nothing trusted: the peer's address and no location. It
// returns nil when there is no HTTP context, or no request in it, which InsertAuthentication stores
// as NULLs.
//
// Exported because an authentication is not only written here: a token minted against a key the
// account registered records where it was asked for the same way a sign-in does, and reading the
// request a second time elsewhere would be a second answer to one question.
func ClientMetadataFromContext(ctx context.Context) *authenticationPkg.ClientMetadata {
	httpContext, ok := ctx.Value(muxPkg.MuxHttpContextContextKey).(*altshiftHttpTypes.HttpContext)
	if !ok || httpContext == nil {
		return nil
	}

	request := httpContext.Request
	if request == nil {
		return nil
	}

	metadata := &authenticationPkg.ClientMetadata{
		IpAddress: httpContext.ClientAddress,
		UserAgent: request.UserAgent(),
	}

	if metadata.IpAddress == "" {
		if host, _, err := net.SplitHostPort(request.RemoteAddr); err == nil && net.ParseIP(host) != nil {
			metadata.IpAddress = host
		}
	}

	if header := request.Header; header != nil && httpContext.TrustClientHeaders {
		metadata.IpAddressCity = forwarded_headers.ClientHeader(header, "X-Client-Geo-City-Name")

		if countryIsoCode := forwarded_headers.ClientHeader(header, "X-Client-Geo-Country-Iso-Code"); countryIsoCode != "" {
			metadata.IpAddressCountry = iso3166.CountryName(countryIsoCode)
		}
	}

	return metadata
}

// CreateSession signs in the account of the email address by the method, minting its first session.
// The id token hash, where there is one, is what the sign-in was made from, which no second sign-in
// may be made from again. The provider's method references are the methods an identity provider
// stated it authenticated the person by; they are recorded with the authentication beside the
// method where the manager records the details, and otherwise ignored.
func (m *Manager) CreateSession(
	ctx context.Context,
	authMethod string,
	emailAddress string,
	idTokenHash []byte,
	providerMethodReferences ...string,
) (*response.Response, *response_error.ResponseError) {
	if authMethod == "" {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("authentication method")),
		}
	}

	signer := m.Signer
	if utils.IsNil(signer) {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("signer")),
		}
	}

	dbscAlgs := m.DbscAlgs
	if len(dbscAlgs) == 0 {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("dbsc algs")),
		}
	}

	dbscRegisterPath := m.DbscRegisterPath
	if dbscRegisterPath == "" {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("dbsc register path")),
		}
	}

	audience := m.CookieDomain
	if audience == "" {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("audience (cookie domain)")),
		}
	}

	if emailAddress == "" {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("email address")),
		}
	}

	selectAccountCtx, selectAccountCtxCancel := altshiftDatabase.MakeTimeoutCtx(ctx)
	defer selectAccountCtxCancel()
	account, err := m.selectEmailAddressAccount(selectAccountCtx, emailAddress, m.Db)
	// The address is no part of the error: one with no account is someone else's, or a typo of it,
	// and the sign-in endpoint has named it on the request by its hash.
	wrappedErr := altshiftErrors.New(fmt.Errorf("select email address account: %w", err))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			if m.unknownAddressSignIn != nil {
				if outcome := signInOutcomeFromContext(ctx); outcome != nil {
					outcome.Accountless = true
				}
				return m.unknownAddressSignIn(ctx, &session_manager_config.SignIn{
					Method:           authMethod,
					EmailAddress:     emailAddress,
					IdTokenHash:      slices.Clone(idTokenHash),
					MethodReferences: methodReferences(authMethod, providerMethodReferences),
					ReturnUrl:        ReturnUrlFromContext(ctx),
				})
			}
			return nil, &response_error.ResponseError{
				ClientError: wrappedErr,
				ProblemDetail: problem_detail.New(
					http.StatusForbidden,
					problem_detail_config.WithDetail("The email address is not associated with an account."),
				),
			}
		}
		return nil, &response_error.ResponseError{ServerError: wrappedErr}
	}
	if account == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("account")),
		}
	}
	accountId := account.Id
	if accountId == "" {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("account id")),
		}
	}

	accountEmailAddress := account.EmailAddress
	if accountEmailAddress == "" {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("authentication account email address")),
		}
	}

	sessionTenant, err := tenant.Of(m.Tenant, account)
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.New(fmt.Errorf("tenant of: %w", err)),
		}
	}
	authorizedParty := sessionTenant.AuthorizedParty()

	if account.Locked {
		return nil, &response_error.ResponseError{
			ProblemDetail: problem_detail.New(
				http.StatusForbidden,
				problem_detail_config.WithDetail("The account is locked."),
			),
		}
	}

	clientMetadata := ClientMetadataFromContext(ctx)

	insertDbCtx, insertDbCancel := altshiftDatabase.MakeTimeoutCtx(ctx)
	defer insertDbCancel()

	var authentication *authenticationPkg.Authentication
	if m.RecordAuthenticationDetails {
		details := &authenticationPkg.Details{
			EmailAddress:     accountEmailAddress,
			MethodReferences: methodReferences(authMethod, providerMethodReferences),
		}
		authentication, err = m.insertAuthenticationWithDetails(insertDbCtx, accountId, idTokenHash, m.AuthenticationDuration, clientMetadata, details, m.Db)
	} else {
		authentication, err = m.insertAuthentication(insertDbCtx, accountId, idTokenHash, m.AuthenticationDuration, clientMetadata, m.Db)
	}
	if err != nil {
		wrappedErr := altshiftErrors.New(fmt.Errorf("insert authentication: %w", err))
		if errors.Is(err, databaseErrors.ErrIdTokenAlreadyUsed) {
			return nil, &response_error.ResponseError{
				ClientError: wrappedErr,
				ProblemDetail: problem_detail.New(
					http.StatusConflict,
					problem_detail_config.WithDetail("This sign-in link has already been used."),
				),
			}
		}
		return nil, &response_error.ResponseError{ServerError: wrappedErr}
	}
	if authentication == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("authentication")),
		}
	}

	authenticationId := authentication.Id
	if authenticationId == "" {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("authentication id")),
		}
	}

	dbscChallenge, err := session.GenerateDbscChallenge()
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(fmt.Errorf("generate dbsc challenge: %w", err)),
		}
	}
	if dbscChallenge == "" {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("dbsc challenge")),
		}
	}

	dbInsertCtx, dbInsertCtxCancel := altshiftDatabase.MakeTimeoutCtx(ctx)
	defer dbInsertCtxCancel()
	err = m.insertDbscChallenge(dbInsertCtx, dbscChallenge, authenticationId, m.DbscChallengeDuration, m.Db)
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.New(
				fmt.Errorf("insert dbsc challenge: %w", err),
				authenticationId,
				dbscChallenge,
			),
		}
	}

	authenticationExpiresAt := authentication.ExpiresAt
	if authenticationExpiresAt == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("authentication expires at")),
		}
	}

	authenticationCreatedAt := authentication.CreatedAt
	if authenticationCreatedAt == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("authentication created at")),
		}
	}

	issuedAt := numeric_date.New(time.Now())

	sessionExpiresAt := altshiftTime.Min(new(time.Now().Add(m.InitialSessionDuration)), authenticationExpiresAt)
	if sessionExpiresAt == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("session expires at")),
		}
	}

	audienceClaimString, err := claim_strings.Convert(audience)
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.New(fmt.Errorf("claim strings convert: %w", err), audience),
		}
	}

	sessionClaims := &session_claims.Claims{
		Claims: registered_claims.Claims{
			Id:        strings.Join([]string{authenticationId, uuid.New().String()}, ":"),
			Issuer:    m.Issuer,
			Audience:  audienceClaimString,
			Subject:   strings.Join([]string{accountId, accountEmailAddress}, ":"),
			ExpiresAt: numeric_date.New(*sessionExpiresAt),
			NotBefore: issuedAt,
			IssuedAt:  issuedAt,
		},
		AuthenticationMethods: []string{authMethod},
		AuthenticatedAt:       numeric_date.New(*authenticationCreatedAt),
		AuthorizedParty:       authorizedParty,
		Roles:                 account.Roles,
	}
	sessionToken, err := session_token.Parse(sessionClaims)
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.New(fmt.Errorf("session token parse: %w", err)),
		}
	}
	if sessionToken == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("session token")),
		}
	}

	sessionTokenString, err := sessionToken.Encode(m.Signer)
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.New(
				fmt.Errorf("new session token encode: %w", err),
				signer,
			),
		}
	}

	// The cookie outlives the session token it carries: the token is short-lived and renewed
	// through the refresh endpoint, which is reachable only for as long as the browser keeps
	// sending the cookie. Expiring the cookie with the token would end the session at the first
	// token expiry, making the authentication's own lifetime unreachable.
	sessionCookie, err := session_cookie.New(
		sessionTokenString,
		*authenticationExpiresAt,
		m.CookieName,
		m.CookieDomain,
		m.SessionCookieOptions...,
	)
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.New(
				fmt.Errorf("session cookie new: %w", err),
				authenticationExpiresAt, m.CookieName, m.CookieDomain,
			),
		}
	}
	if sessionCookie == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("session cookie")),
		}
	}

	headers := []*response.HeaderEntry{
		{
			Name:  setCookieHeaderName,
			Value: sessionCookie.String(),
		},
		{
			Name: session.DbscSessionRegistrationHeaderName,
			Value: fmt.Sprintf(
				"(%s); path=\"%s\"; challenge=\"%s\"",
				strings.Join(dbscAlgs, " "),
				dbscRegisterPath,
				dbscChallenge,
			),
		},
	}
	// Copies, so that what a sign-in endpoint does to its response is not every later sign-in's.
	for _, header := range m.signInHeaders {
		if header != nil {
			headers = append(headers, &response.HeaderEntry{Name: header.Name, Value: header.Value, Overwrite: header.Overwrite})
		}
	}

	return &response.Response{Headers: headers}, nil
}

func (m *Manager) RefreshSession(
	authentication *authenticationPkg.Authentication,
	sessionToken *session_token.Token,
	authenticationMethod string,
	sessionDuration time.Duration,
) (*response.Response, *response_error.ResponseError) {
	if authentication == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("authentication")),
		}
	}

	if sessionToken == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("session token")),
		}
	}

	if authenticationMethod == "" {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("authentication method")),
		}
	}

	signer := m.Signer
	if utils.IsNil(signer) {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("signer")),
		}
	}

	// The token is renewed for as long as the session is in use, so how long ago it expired is how
	// long the session has sat idle. Past the bound the cookie is cleared, as for an ended
	// authentication: it can no longer be renewed, and signing in again is the way back.
	if idleDuration := m.IdleDuration; idleDuration > 0 {
		claims := sessionToken.Claims
		if claims == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("session token claims")),
			}
		}
		expiresAt := claims.ExpiresAt
		if expiresAt == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("session token claims expires at")),
			}
		}
		if time.Since(expiresAt.Time) > idleDuration {
			return nil, &response_error.ResponseError{
				Headers: m.ClearingHeaders(),
				ProblemDetail: problem_detail.New(
					http.StatusUnauthorized,
					problem_detail_config.WithDetail("The session has been idle for too long."),
				),
			}
		}
	}

	newSessionToken, err := sessionToken.Refresh(authentication, sessionDuration, authenticationMethod)
	if err != nil {
		if errors.Is(err, sessionErrors.ErrEndedAuthentication) {
			return nil, &response_error.ResponseError{
				Headers: m.ClearingHeaders(),
				ProblemDetail: problem_detail.New(
					http.StatusUnauthorized,
					problem_detail_config.WithDetail("The session's authentication has ended."),
				),
			}
		} else if errors.Is(err, sessionErrors.ErrExpiredAuthentication) {
			return nil, &response_error.ResponseError{
				ProblemDetail: problem_detail.New(
					http.StatusUnauthorized,
					problem_detail_config.WithDetail("The session's authentication has expired."),
				),
			}
		} else if errors.Is(err, sessionErrors.ErrLockedAccount) {
			return nil, &response_error.ResponseError{
				ProblemDetail: problem_detail.New(
					http.StatusForbidden,
					problem_detail_config.WithDetail("The account is locked."),
				),
			}
		}

		return nil, &response_error.ResponseError{ServerError: fmt.Errorf("session token refresh: %w", err)}
	}
	if newSessionToken == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("new session token")),
		}
	}

	newSessionTokenClaims := newSessionToken.Claims
	if newSessionTokenClaims == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("new session token claims")),
		}
	}
	// The tenant is read again, as the roles are, rather than kept from the session renewed: the fixed
	// one of a login serving one tenant, and otherwise the one the account belongs to now. A session
	// from before the tenant was fixed, from under another, or of an account since moved to another
	// tenant or to none, is not renewed for the tenant it named.
	sessionTenant, err := tenant.Of(m.Tenant, authentication.Account)
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.New(fmt.Errorf("tenant of: %w", err)),
		}
	}
	newSessionTokenClaims.AuthorizedParty = sessionTenant.AuthorizedParty()
	newSessionToken.TenantId = ""
	newSessionToken.TenantName = ""
	if sessionTenant != nil {
		newSessionToken.TenantId = sessionTenant.Id
		newSessionToken.TenantName = sessionTenant.Name
	}
	newSessionTokenExpiresAt := newSessionTokenClaims.ExpiresAt
	if newSessionTokenExpiresAt == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("new session token claims expires at")),
		}
	}

	newSessionTokenString, err := newSessionToken.Encode(signer)
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.New(
				fmt.Errorf("new session token encode: %w", err),
				signer,
			),
		}
	}

	authenticationExpiresAt := authentication.ExpiresAt
	if authenticationExpiresAt == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("authentication expires at")),
		}
	}

	// As when the session is created, the cookie outlives the token it carries and expires with
	// the authentication instead, so that a client can reach the refresh endpoint with an expired
	// token. A DBSC-bound session is the exception: there the browser performs the refresh when
	// the cookie expires, so its cookie must keep expiring with the token to stay armed.
	cookieExpiresAt := *authenticationExpiresAt
	if authenticationMethod == authentication_method.Dbsc {
		cookieExpiresAt = newSessionTokenExpiresAt.Time
	}

	sessionCookie, err := session_cookie.New(
		newSessionTokenString,
		cookieExpiresAt,
		m.CookieName,
		m.CookieDomain,
		m.SessionCookieOptions...,
	)
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.New(
				fmt.Errorf("session cookie new: %w", err),
				cookieExpiresAt, m.CookieName, m.CookieDomain,
			),
		}
	}
	if sessionCookie == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("session cookie")),
		}
	}

	return &response.Response{
		Headers: []*response.HeaderEntry{{Name: setCookieHeaderName, Value: sessionCookie.String()}},
	}, nil
}

// MintToken issues a session token for an authentication that presents none, and returns it
// with its encoded form. The authentication is verified first: it must not have ended or
// expired, and the account must not be locked.
//
// Separate from MintSession because not every holder of a session is a browser. A token minted
// against a key the account registered is carried in a header by a script, and has no cookie to
// be put in -- while everything that decides what the token says, down to the shape of "sub"
// and "jti", is the same and belongs in one place rather than in a copy per caller.
//
// mint_token_config.WithKeyThumbprint binds the token to a key (RFC 9449): the thumbprint of the
// key whose DPoP proof the token was asked for with, which every request presenting the token must
// then carry a proof by. Without it the token is a bearer token, as before. A browser session is
// never bound; DBSC binds its cookie instead.
//
// mint_token_config.WithAudience names the one service the token is for, in place of the cookie
// domain every service sharing the session accepts.
//
// mint_token_config.WithApiKeyId names the registered key the token is minted against, so that an
// authorizer restricted to some keys can tell its sessions from another key's.
func (m *Manager) MintToken(
	authentication *authenticationPkg.Authentication,
	authenticationMethod string,
	sessionDuration time.Duration,
	options ...mint_token_config.Option,
) (*session_token.Token, string, *response_error.ResponseError) {
	if authentication == nil {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("authentication")),
		}
	}

	if authenticationMethod == "" {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("authentication method")),
		}
	}

	signer := m.Signer
	if utils.IsNil(signer) {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("signer")),
		}
	}

	config := mint_token_config.New(options...)

	audience := config.Audience
	if audience == "" {
		audience = m.CookieDomain
	}
	if audience == "" {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("audience (cookie domain)")),
		}
	}

	authenticationId := authentication.Id
	if authenticationId == "" {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("authentication id")),
		}
	}

	authenticationExpiresAt := authentication.ExpiresAt
	if authenticationExpiresAt == nil {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("authentication expires at")),
		}
	}

	authenticationCreatedAt := authentication.CreatedAt
	if authenticationCreatedAt == nil {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("authentication created at")),
		}
	}

	if authentication.Ended {
		return nil, "", &response_error.ResponseError{
			Headers: m.ClearingHeaders(),
			ProblemDetail: problem_detail.New(
				http.StatusUnauthorized,
				problem_detail_config.WithDetail("The session's authentication has ended."),
			),
		}
	}

	if time.Now().After(*authenticationExpiresAt) {
		return nil, "", &response_error.ResponseError{
			ProblemDetail: problem_detail.New(
				http.StatusUnauthorized,
				problem_detail_config.WithDetail("The session's authentication has expired."),
			),
		}
	}

	account := authentication.Account
	if account == nil {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("authentication account")),
		}
	}

	if account.Locked {
		return nil, "", &response_error.ResponseError{
			ProblemDetail: problem_detail.New(
				http.StatusForbidden,
				problem_detail_config.WithDetail("The account is locked."),
			),
		}
	}

	accountId := account.Id
	if accountId == "" {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("authentication account id")),
		}
	}

	accountEmailAddress := account.EmailAddress
	if accountEmailAddress == "" {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(empty_error.New("authentication account email address")),
		}
	}

	sessionTenant, err := tenant.Of(m.Tenant, account)
	if err != nil {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.New(fmt.Errorf("tenant of: %w", err)),
		}
	}
	authorizedParty := sessionTenant.AuthorizedParty()

	sessionExpiresAt := altshiftTime.Min(new(time.Now().Add(sessionDuration)), authenticationExpiresAt)
	if sessionExpiresAt == nil {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("session expires at")),
		}
	}

	audienceClaimString, err := claim_strings.Convert(audience)
	if err != nil {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.New(fmt.Errorf("claim strings convert: %w", err), audience),
		}
	}

	issuedAt := numeric_date.New(time.Now())

	sessionClaims := &session_claims.Claims{
		Claims: registered_claims.Claims{
			Id:        strings.Join([]string{authenticationId, uuid.New().String()}, ":"),
			Issuer:    m.Issuer,
			Audience:  audienceClaimString,
			Subject:   strings.Join([]string{accountId, accountEmailAddress}, ":"),
			ExpiresAt: numeric_date.New(*sessionExpiresAt),
			NotBefore: issuedAt,
			IssuedAt:  issuedAt,
		},
		AuthenticationMethods: []string{authenticationMethod},
		AuthenticatedAt:       numeric_date.New(*authenticationCreatedAt),
		AuthorizedParty:       authorizedParty,
		Roles:                 account.Roles,
	}

	sessionToken, err := session_token.Parse(sessionClaims)
	if err != nil {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.New(fmt.Errorf("session token parse: %w", err)),
		}
	}
	if sessionToken == nil {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("session token")),
		}
	}

	sessionToken.KeyThumbprint = config.KeyThumbprint
	sessionToken.ApiKeyId = config.ApiKeyId

	sessionTokenString, err := sessionToken.Encode(signer)
	if err != nil {
		return nil, "", &response_error.ResponseError{
			ServerError: altshiftErrors.New(fmt.Errorf("session token encode: %w", err), signer),
		}
	}

	return sessionToken, sessionTokenString, nil
}

// PastIdleBound is when the authentication's session began to sit idle, if that was longer ago than
// the idle bound, and nil if it was not or there is no bound. A session that presents no token cannot
// say when its last one expired, so that is read from the authentication's SessionExpiresAt, which
// the DBSC endpoints record when the session is bound and at every refresh. An authentication
// without one was bound before it was recorded, and is not measured; its refresh records one.
func (m *Manager) PastIdleBound(authentication *authenticationPkg.Authentication) *time.Time {
	idleDuration := m.IdleDuration
	if idleDuration <= 0 || authentication == nil {
		return nil
	}

	idleSince := authentication.SessionExpiresAt
	if idleSince == nil || time.Since(*idleSince) <= idleDuration {
		return nil
	}

	return idleSince
}

// MintSession issues a session for an authentication that presents no session token, and returns the
// response carrying it as a cookie. A DBSC refresh arrives without the bound cookie -- that is what
// triggers it -- so there is no previous token whose claims could be carried over, as RefreshSession
// does.
//
// As elsewhere, the cookie expires with the token when the session is device bound, so that the
// browser keeps refreshing it.
//
// The idle bound applies as it does in RefreshSession, refused with sessionErrors.ErrIdleSession and
// measured as PastIdleBound measures it.
func (m *Manager) MintSession(
	authentication *authenticationPkg.Authentication,
	authenticationMethod string,
	sessionDuration time.Duration,
) (*response.Response, *response_error.ResponseError) {
	if idleSince := m.PastIdleBound(authentication); idleSince != nil {
		return nil, &response_error.ResponseError{
			ClientError: altshiftErrors.NewWithTrace(sessionErrors.ErrIdleSession, *idleSince),
			Headers:     m.ClearingHeaders(),
			ProblemDetail: problem_detail.New(
				http.StatusUnauthorized,
				problem_detail_config.WithDetail("The session has been idle for too long."),
			),
		}
	}

	sessionToken, sessionTokenString, responseError := m.MintToken(
		authentication,
		authenticationMethod,
		sessionDuration,
	)
	if responseError != nil {
		return nil, responseError
	}
	if sessionToken == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("session token")),
		}
	}

	authenticationExpiresAt := authentication.ExpiresAt
	if authenticationExpiresAt == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("authentication expires at")),
		}
	}

	cookieExpiresAt := *authenticationExpiresAt
	if authenticationMethod == authentication_method.Dbsc {
		sessionClaims := sessionToken.Claims
		if sessionClaims == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("session claims")),
			}
		}

		sessionExpiresAt := sessionClaims.ExpiresAt
		if sessionExpiresAt == nil {
			return nil, &response_error.ResponseError{
				ServerError: altshiftErrors.NewWithTrace(nil_error.New("session expires at")),
			}
		}

		cookieExpiresAt = sessionExpiresAt.Time
	}

	sessionCookie, err := session_cookie.New(
		sessionTokenString,
		cookieExpiresAt,
		m.CookieName,
		m.CookieDomain,
		m.SessionCookieOptions...,
	)
	if err != nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.New(
				fmt.Errorf("session cookie new: %w", err),
				cookieExpiresAt, m.CookieName, m.CookieDomain,
			),
		}
	}
	if sessionCookie == nil {
		return nil, &response_error.ResponseError{
			ServerError: altshiftErrors.NewWithTrace(nil_error.New("session cookie")),
		}
	}

	return &response.Response{
		Headers: []*response.HeaderEntry{{Name: setCookieHeaderName, Value: sessionCookie.String()}},
	}, nil
}

// methodReferences are the methods a sign-in was made by: the service's own first, then the
// provider's, in lower case, each once.
func methodReferences(authMethod string, providerMethodReferences []string) []string {
	references := []string{authMethod}
	for _, reference := range providerMethodReferences {
		reference = strings.ToLower(strings.TrimSpace(reference))
		if reference != "" && !slices.Contains(references, reference) {
			references = append(references, reference)
		}
	}

	return references
}

// ClearingHeaders are what a response that ends this browser's session carries: Clear-Site-Data for
// every cookie of the site, or, with ClearOwnCookie, the manager's cookie alone, expired. A cookie
// that cannot be named -- a Manager made without New, with no cookie name or domain -- falls back to
// clearing the site, as before ClearOwnCookie.
func (m *Manager) ClearingHeaders() []*response.HeaderEntry {
	if m.ClearOwnCookie {
		cookie, err := session_cookie.Expired(m.CookieName, m.CookieDomain, m.SessionCookieOptions...)
		if err == nil && cookie != nil {
			return []*response.HeaderEntry{{Name: setCookieHeaderName, Value: cookie.String()}}
		}
	}

	return []*response.HeaderEntry{{Name: clearSiteDataHeaderName, Value: clearSiteDataCookies}}
}

func New(
	signer altshiftCryptoInterfaces.NamedSigner,
	db *sql.DB,
	issuer string,
	cookieDomain string,
	options ...session_manager_config.Option,
) (*Manager, error) {
	if utils.IsNil(signer) {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("signer"))
	}

	if db == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("db"))
	}

	if issuer == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("issuer"))
	}

	if cookieDomain == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("cookie domain"))
	}

	config := session_manager_config.New(options...)

	// The cookie it would expire must be one it can name.
	if config.ClearOwnCookie && config.CookieName == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("cookie name"))
	}

	var fixedTenant *tenant.Tenant
	if config.RecordAuthenticationDetails && config.InsertAuthenticationWithDetails == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("insert authentication with details"))
	}

	if config.FixedTenant || config.TenantId != "" || config.TenantName != "" {
		var err error
		fixedTenant, err = tenant.New(config.TenantId, config.TenantName)
		if err != nil {
			return nil, fmt.Errorf("tenant new: %w", err)
		}
	}

	return &Manager{
		Signer:                          signer,
		Db:                              db,
		Issuer:                          issuer,
		CookieDomain:                    cookieDomain,
		CookieName:                      config.CookieName,
		InitialSessionDuration:          config.InitialSessionDuration,
		AuthenticationDuration:          config.AuthenticationDuration,
		IdleDuration:                    config.IdleDuration,
		DbscChallengeDuration:           config.DbscChallengeDuration,
		DbscRegisterPath:                config.DbscRegisterPath,
		DbscAlgs:                        config.DbscAlgs,
		SessionCookieOptions:            config.SessionCookieOptions,
		ClearOwnCookie:                  config.ClearOwnCookie,
		Tenant:                          fixedTenant,
		RecordAuthenticationDetails:     config.RecordAuthenticationDetails,
		selectEmailAddressAccount:       config.SelectEmailAddressAccount,
		insertAuthentication:            config.InsertAuthentication,
		insertAuthenticationWithDetails: config.InsertAuthenticationWithDetails,
		insertDbscChallenge:             config.InsertDbscChallenge,
		unknownAddressSignIn:            config.UnknownAddressSignIn,
		signInHeaders:                   config.SignInHeaders,
	}, nil
}
