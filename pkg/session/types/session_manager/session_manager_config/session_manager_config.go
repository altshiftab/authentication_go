package session_manager_config

import (
	"context"
	"database/sql"
	"time"

	"github.com/altshiftab/authentication_go/pkg/database"
	accountPkg "github.com/altshiftab/authentication_go/pkg/database/types/account"
	authenticationPkg "github.com/altshiftab/authentication_go/pkg/database/types/authentication"
	"github.com/altshiftab/authentication_go/pkg/session/types/endpoint/dbsc_refresh_endpoint/dbsc_refresh_endpoint_config"
	"github.com/altshiftab/authentication_go/pkg/session/types/endpoint/dbsc_register_endpoint/dbsc_register_endpoint_config"
	"github.com/altshiftab/authentication_go/pkg/session/types/session_cookie/session_cookie_config"
	muxResponse "github.com/altshiftab/utils_go/pkg/http/mux/types/response"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
)

var (
	DefaultCookieName = "session"
	// The session token is short-lived: revocation is only enforced when a session is refreshed,
	// so the token's lifetime is how long a revoked session remains usable.
	//
	// A device bound session's first cookie expires with this token, so the two minute floor
	// described in dbsc_refresh_endpoint_config.DefaultSessionDuration applies here too.
	DefaultInitialSessionDuration = 15 * time.Minute
	DefaultAuthenticationDuration = 12 * time.Hour
	DefaultDbscChallengeDuration  = dbsc_refresh_endpoint_config.DefaultChallengeDuration
	DefaultDbscRegisterPath       = dbsc_register_endpoint_config.DefaultPath
	DefaultDbscAlgs               = []string{"ES256"}

	// Zero leaves a session renewable for as long as its authentication lasts, however long it has
	// sat unused. See WithIdleDuration.
	DefaultIdleDuration time.Duration = 0

	DefaultSelectEmailAddressAccount = database.SelectEmailAddressAccount
	DefaultInsertAuthentication      = database.InsertAuthentication
	// DefaultInsertAuthenticationWithDetails is the insert used where the details are recorded.
	DefaultInsertAuthenticationWithDetails = database.InsertAuthenticationWithDetails
	DefaultInsertDbscChallenge             = database.InsertDbscChallenge
)

type Config struct {
	CookieName string
	// ClearOwnCookie has a session that ends drop the manager's cookie alone; see WithClearOwnCookie.
	ClearOwnCookie            bool
	InitialSessionDuration    time.Duration
	AuthenticationDuration    time.Duration
	IdleDuration              time.Duration
	DbscChallengeDuration     time.Duration
	DbscRegisterPath          string
	DbscAlgs                  []string
	SelectEmailAddressAccount func(ctx context.Context, emailAddress string, database *sql.DB) (*accountPkg.Account, error)
	InsertAuthentication      func(ctx context.Context, accountId string, idTokenHash []byte, expirationDuration time.Duration, metadata *authenticationPkg.ClientMetadata, database *sql.DB) (*authenticationPkg.Authentication, error)
	InsertDbscChallenge       func(ctx context.Context, challenge string, authenticationId string, expirationDuration time.Duration, db *sql.DB) error
	SessionCookieOptions      []session_cookie_config.Option
	TenantId                  string
	TenantName                string
	// FixedTenant is a manager WithTenant was given, whose id and name session_manager.New then
	// holds to be set even where both are empty.
	FixedTenant bool

	// RecordAuthenticationDetails records with each authentication the details of the sign-in, with
	// InsertAuthenticationWithDetails in place of InsertAuthentication; see
	// WithRecordAuthenticationDetails.
	RecordAuthenticationDetails     bool
	InsertAuthenticationWithDetails func(ctx context.Context, accountId string, idTokenHash []byte, expirationDuration time.Duration, metadata *authenticationPkg.ClientMetadata, details *authenticationPkg.Details, database *sql.DB) (*authenticationPkg.Authentication, error)

	// UnknownAddressSignIn answers a sign-in by an address with no account; see
	// WithUnknownAddressSignIn.
	UnknownAddressSignIn UnknownAddressSignIn

	// SignInHeaders are added to every account's sign-in; see WithSignInHeaders.
	SignInHeaders []*muxResponse.HeaderEntry
}

// SignIn is a sign-in by an address the session manager finds no account for, as it hands it to
// the function WithUnknownAddressSignIn gives it.
type SignIn struct {
	// Method is how the sign-in was made, as authentication_method names it.
	Method string
	// EmailAddress is the address it was made by, as the sign-in endpoint passed it.
	EmailAddress string
	// IdTokenHash is the hash of what proved it -- the identity provider's ID token, the magic
	// link's nonce -- which the session manager records to refuse a second time. Whatever answers
	// the sign-in has to refuse it a second time too.
	IdTokenHash []byte
	// MethodReferences are the methods it was made by, as "amr" names them: the method's own, then
	// those the identity provider stated, in lower case, each once.
	MethodReferences []string
	// ReturnUrl is where the sign-in endpoint sends the user once it is answered, where the endpoint
	// knows: the SSO callback and the magic link's validation do. The ID-token endpoint, whose page
	// goes on by itself, knows only where it takes one (id_token_endpoint_config.WithReturnUrlDomain)
	// and the page names one, and it is empty otherwise.
	ReturnUrl string
}

// UnknownAddressSignIn answers a sign-in by an address with no account, in place of the refusal the
// session manager gives it otherwise. Its response is the sign-in endpoint's, which adds where to
// go next as it does to a session's. A locked account is not unknown, and never reaches it.
//
// A refusal is the endpoint's refusal, answered as it is, with nothing added of where the sign-in
// was going. One that sends the browser on elsewhere -- a login that signs in only some of those
// the address could be, sending the rest to the login that does -- is a refusal with a Location
// header, which the mux answers with a 303 there. Its problem detail keeps an error status (403,
// say): the mux takes a ResponseError for one only by that status, and a redirect status there is
// an invalid response error, answered with a 500. A redirect moves a browser that navigated to the
// endpoint, as it does to the SSO callback and the magic link's validation; the ID-token endpoint
// is fetched by its page, which a redirect does not move.
type UnknownAddressSignIn func(ctx context.Context, signIn *SignIn) (*muxResponse.Response, *response_error.ResponseError)

type Option func(*Config)

func New(options ...Option) *Config {
	config := &Config{
		CookieName:                DefaultCookieName,
		InitialSessionDuration:    DefaultInitialSessionDuration,
		AuthenticationDuration:    DefaultAuthenticationDuration,
		IdleDuration:              DefaultIdleDuration,
		DbscChallengeDuration:     DefaultDbscChallengeDuration,
		DbscRegisterPath:          DefaultDbscRegisterPath,
		DbscAlgs:                  DefaultDbscAlgs,
		SelectEmailAddressAccount: DefaultSelectEmailAddressAccount,
		InsertAuthentication:      DefaultInsertAuthentication,
		InsertDbscChallenge:       DefaultInsertDbscChallenge,

		InsertAuthenticationWithDetails: DefaultInsertAuthenticationWithDetails,
	}
	for _, option := range options {
		option(config)
	}

	return config
}

func WithCookieName(cookieName string) Option {
	return func(config *Config) {
		config.CookieName = cookieName
	}
}

func WithInitialSessionDuration(initialSessionDuration time.Duration) Option {
	return func(config *Config) {
		config.InitialSessionDuration = initialSessionDuration
	}
}

func WithAuthenticationDuration(authenticationDuration time.Duration) Option {
	return func(config *Config) {
		config.AuthenticationDuration = authenticationDuration
	}
}

// WithIdleDuration bounds how long a session token may have been expired and still be renewed
// from its cookie. The token is renewed for as long as the session is in use, so how long ago it
// expired is how long the session has sat idle; past this, signing in again is the only way back.
// Without it, a cookie copied at any point stays renewable until the authentication expires. A device
// bound session is held to the same bound, measured from the expiry its last refresh recorded. Zero
// turns the bound off.
func WithIdleDuration(idleDuration time.Duration) Option {
	return func(config *Config) {
		config.IdleDuration = idleDuration
	}
}

func WithDbscChallengeDuration(dbscChallengeDuration time.Duration) Option {
	return func(config *Config) {
		config.DbscChallengeDuration = dbscChallengeDuration
	}
}

func WithDbscRegisterPath(dbscRegisterPath string) Option {
	return func(config *Config) {
		config.DbscRegisterPath = dbscRegisterPath
	}
}

func WithDbscAlgs(dbscAlgs []string) Option {
	return func(config *Config) {
		config.DbscAlgs = dbscAlgs
	}
}

func WithSelectEmailAddressAccount(selectEmailAddressAccount func(ctx context.Context, emailAddress string, database *sql.DB) (*accountPkg.Account, error)) Option {
	return func(config *Config) {
		config.SelectEmailAddressAccount = selectEmailAddressAccount
	}
}

func WithInsertAuthentication(insertAuthentication func(ctx context.Context, accountId string, idTokenHash []byte, expirationDuration time.Duration, metadata *authenticationPkg.ClientMetadata, database *sql.DB) (*authenticationPkg.Authentication, error)) Option {
	return func(config *Config) {
		config.InsertAuthentication = insertAuthentication
	}
}

func WithInsertDbscChallenge(insertDbscChallenge func(ctx context.Context, challenge string, authenticationId string, expirationDuration time.Duration, db *sql.DB) error) Option {
	return func(config *Config) {
		config.InsertDbscChallenge = insertDbscChallenge
	}
}

// WithClearOwnCookie has the responses that end this browser's session -- an authentication that has
// ended, a session idle past the bound -- expire the manager's own cookie, rather than send
// Clear-Site-Data: "cookies", which drops every cookie of the site: of the registrable domain, so
// the sessions of every other service under it as well. A service whose domain other services share
// with sessions of their own, as tenant logins under one operator's domain do, wants it; one that is
// the only service under its domain loses nothing without it. The responses that carry the headers
// are the manager's; the end endpoint takes the same headers through its ClearingHeaders, from
// Manager.ClearingHeaders.
func WithClearOwnCookie(clearOwnCookie bool) Option {
	return func(config *Config) {
		config.ClearOwnCookie = clearOwnCookie
	}
}

func WithSessionCookieOptions(sessionCookieOptions ...session_cookie_config.Option) Option {
	return func(config *Config) {
		config.SessionCookieOptions = sessionCookieOptions
	}
}

// WithTenant sets the tenant every session is minted for: a login serving one tenant alone, whose
// accounts are that tenant's members. Without it, sessions are minted for no tenant.
// session_manager.New refuses an id or a name left empty, and an id with a colon in it.
func WithTenant(id string, name string) Option {
	return func(config *Config) {
		config.TenantId = id
		config.TenantName = name
		config.FixedTenant = true
	}
}

// WithRecordAuthenticationDetails records with each authentication the account's email address and
// the methods it was made by -- the session's own and those the identity provider stated -- which
// an OpenID provider states in the ID tokens it issues for the session's holder. The authentication
// table needs the columns authentication.Authentication declares for them: regenerate the schema
// and apply it before turning this on. Off, the authentication is inserted as before, naming
// neither.
func WithRecordAuthenticationDetails(recordAuthenticationDetails bool) Option {
	return func(config *Config) {
		config.RecordAuthenticationDetails = recordAuthenticationDetails
	}
}

func WithInsertAuthenticationWithDetails(insertAuthenticationWithDetails func(ctx context.Context, accountId string, idTokenHash []byte, expirationDuration time.Duration, metadata *authenticationPkg.ClientMetadata, details *authenticationPkg.Details, database *sql.DB) (*authenticationPkg.Authentication, error)) Option {
	return func(config *Config) {
		config.InsertAuthenticationWithDetails = insertAuthenticationWithDetails
	}
}

// WithSignInHeaders has every sign-in that starts an account's session answer with the headers
// too, after the session's own: a cookie of the service's that the session supersedes, expired. A
// sign-in by an address with no account is answered by UnknownAddressSignIn alone, and a session
// renewed is no sign-in; neither has them.
func WithSignInHeaders(headers ...*muxResponse.HeaderEntry) Option {
	return func(config *Config) {
		config.SignInHeaders = headers
	}
}

// WithUnknownAddressSignIn has a sign-in by an address with no account answered by the function,
// rather than refused: a service that signs people in for others -- a central login vouching, to a
// tenant's own login, for that tenant's members -- answers it with something of its own in place
// of a session. Nothing is recorded of such a sign-in, no authentication and no session, so the
// function is to keep it from being made twice (SignIn.IdTokenHash). Unset, the address is refused
// as having no account.
func WithUnknownAddressSignIn(unknownAddressSignIn UnknownAddressSignIn) Option {
	return func(config *Config) {
		config.UnknownAddressSignIn = unknownAddressSignIn
	}
}
