package callback_endpoint_config

import (
	"context"
	"database/sql"
	"github.com/altshiftab/authentication_go/pkg/log_options"
	"time"

	"github.com/altshiftab/authentication_go/pkg/sso/types/provider_claims"

	"github.com/altshiftab/authentication_go/pkg/database"
	"github.com/altshiftab/authentication_go/pkg/database/types/oauth_flow"
	"github.com/altshiftab/authentication_go/pkg/sso/errors/oauth_error"
)

var (
	DefaultCallbackCookieName          = "callback_id"
	DefaultPopOauthFlow                = database.PopOauthFlow
	DefaultPopExpiredOauthFlowByState  = database.PopExpiredOauthFlowByState
	DefaultRequireStrongAuthentication = false
	DefaultRequireOrganization         = false
	// The methods accepted as satisfying a multi-factor requirement; see the provider claims.
	DefaultStrongAuthenticationMethodReferences = provider_claims.StrongAuthenticationMethodReferences
)

// DefaultClassifyOauthError is the default classifier; it defers to the error's
// own Category method.
func DefaultClassifyOauthError(err *oauth_error.Error) oauth_error.Category {
	return err.Category()
}

type Config struct {
	CallbackCookieName string
	PopOauthFlow       func(ctx context.Context, id string, database *sql.DB) (*oauth_flow.Flow, error)
	// LoginPath is the path of the login endpoint whose flows the callback completes. With one, a
	// browser that comes back after its flow expired is sent there to sign in again; without, it is
	// refused.
	LoginPath                  string
	PopExpiredOauthFlowByState func(ctx context.Context, state string, now time.Time, database *sql.DB) (*oauth_flow.Flow, error)

	// ClassifyOauthError maps an OAuth error to a category. Override it for
	// provider-specific precision (e.g. a Google-only deployment). The problem
	// page each category redirects to is derived from the origin passed to the
	// endpoint's Initialize method.
	ClassifyOauthError func(*oauth_error.Error) oauth_error.Category
	// RequireStrongAuthentication rejects a sign-in unless the identity provider states it used one
	// of StrongAuthenticationMethodReferences. It is not a count of factors: a passkey is a single
	// step but two factors, possession of the device and the biometric or PIN unlocking it, and the
	// providers report it without saying "mfa".
	//
	// Providers state their methods only when asked, and may stay silent even then, so enabling
	// this turns an unproven method into a refusal.
	RequireStrongAuthentication bool
	// StrongAuthenticationMethodReferences are the "amr" values accepted as satisfying
	// RequireStrongAuthentication.
	StrongAuthenticationMethodReferences []string
	// RequireOrganization refuses accounts that belong to no organization: personal accounts, which
	// no organization administers and on which therefore no authentication policy can be required.
	// Google omits the hosted domain for them; Microsoft places them in a fixed consumer tenant,
	// which the claims report as no organization.
	RequireOrganization bool
	// AllowedOrganizations restricts sign-in to accounts belonging to one of these organizations:
	// hosted domains for Google, tenants for Microsoft. Empty places no restriction. A non-empty
	// list implies an organization is required, since an account without one cannot be on it.
	AllowedOrganizations []string
	// RequireEmailDomainOwnerVerified refuses an account whose organization has not verified the
	// domain of its email address, where the provider's claims say so: Microsoft's "xms_edov", which
	// the app registration has to ask for. Such an address can be anyone's, and the sign-in finds
	// the account by it. A claim that is absent or unreadable is refused as well. Only claims that
	// can say take it -- callback_endpoint.New refuses it for others, such as Google's, whose
	// email_verified is required regardless.
	RequireEmailDomainOwnerVerified bool

	// Issuers are the values the provider writes in an ID token's "iss". Given them, the endpoint
	// holds every ID token to them, to the client id in "aud" and to its "exp" itself, whatever the
	// authenticator it is given checks; see WithIssuers.
	Issuers []string
	// RequireNonce refuses an ID token that carries no nonce. One that carries a nonce is held to
	// the flow's whether or not this is set.
	RequireNonce bool

	// Log is what the endpoint's audit lines say about the person they concern, and what the
	// service adds to them; see log_options. Empty by default: an id, and no address at all.
	Log *log_options.Config
}

type Option func(*Config)

func New(options ...Option) *Config {
	config := &Config{
		Log:                                  log_options.New(),
		CallbackCookieName:                   DefaultCallbackCookieName,
		RequireStrongAuthentication:          DefaultRequireStrongAuthentication,
		StrongAuthenticationMethodReferences: DefaultStrongAuthenticationMethodReferences,
		RequireOrganization:                  DefaultRequireOrganization,
		PopOauthFlow:                         DefaultPopOauthFlow,
		PopExpiredOauthFlowByState:           DefaultPopExpiredOauthFlowByState,
		ClassifyOauthError:                   DefaultClassifyOauthError,
	}
	for _, option := range options {
		option(config)
	}

	return config
}

func WithCallbackCookieName(callbackCookieName string) Option {
	return func(config *Config) {
		config.CallbackCookieName = callbackCookieName
	}
}

func WithPopOauthFlow(popOauthFlow func(ctx context.Context, id string, database *sql.DB) (*oauth_flow.Flow, error)) Option {
	return func(config *Config) {
		config.PopOauthFlow = popOauthFlow
	}
}

func WithLoginPath(loginPath string) Option {
	return func(config *Config) {
		config.LoginPath = loginPath
	}
}

func WithPopExpiredOauthFlowByState(
	popExpiredOauthFlowByState func(ctx context.Context, state string, now time.Time, database *sql.DB) (*oauth_flow.Flow, error),
) Option {
	return func(config *Config) {
		config.PopExpiredOauthFlowByState = popExpiredOauthFlowByState
	}
}

func WithOauthErrorClassifier(classify func(*oauth_error.Error) oauth_error.Category) Option {
	return func(config *Config) {
		config.ClassifyOauthError = classify
	}
}

func WithRequireStrongAuthentication(requireStrongAuthentication bool) Option {
	return func(config *Config) {
		config.RequireStrongAuthentication = requireStrongAuthentication
	}
}

func WithRequireOrganization(requireOrganization bool) Option {
	return func(config *Config) {
		config.RequireOrganization = requireOrganization
	}
}

func WithAllowedOrganizations(allowedOrganizations []string) Option {
	return func(config *Config) {
		config.AllowedOrganizations = allowedOrganizations
	}
}

func WithRequireEmailDomainOwnerVerified(requireEmailDomainOwnerVerified bool) Option {
	return func(config *Config) {
		config.RequireEmailDomainOwnerVerified = requireEmailDomainOwnerVerified
	}
}

func WithStrongAuthenticationMethodReferences(strongAuthenticationMethodReferences []string) Option {
	return func(config *Config) {
		config.StrongAuthenticationMethodReferences = strongAuthenticationMethodReferences
	}
}

// WithLog sets what the endpoint's audit lines say about the person they concern, and what the
// service adds to them, from log_options' options.
func WithLog(options ...log_options.Option) Option {
	return func(config *Config) {
		config.Log = log_options.New(options...)
	}
}

// WithIssuers has the endpoint hold every ID token to the issuers, to its client id as audience and
// to its expiry itself, as id_token_endpoint does, rather than trust the authenticator it is given to
// have been configured to. An authenticator with no claims validator checks the signature alone, and
// an ID token is signed alike for every client of the provider.
//
// Unset, the endpoint checks none of them, as before it could. A token redeemed from the provider's
// token endpoint with this client's code and verifier is this client's in any case; the checks are
// the second layer, for a provider that issues ID tokens to many clients of one operator, as a
// central login does to every tenant's.
func WithIssuers(issuers ...string) Option {
	return func(config *Config) {
		config.Issuers = issuers
	}
}

// WithRequireNonce refuses an ID token without a nonce, for a provider asked for one with
// login_endpoint_config.WithNonce. A provider that does not write one back -- Google and Microsoft
// do, but only when asked -- is refused under it. WithOidcIssuer sets it with the issuer.
func WithRequireNonce(requireNonce bool) Option {
	return func(config *Config) {
		config.RequireNonce = requireNonce
	}
}

// WithOidcIssuer holds the endpoint to one OpenID provider asked for a nonce with
// login_endpoint_config.WithNonce: every ID token must name issuer in "iss" and this client in
// "aud", be unexpired, and carry the flow's nonce. It is WithIssuers(issuer) and
// WithRequireNonce(true) in one, so that neither is left out: each alone leaves the other check off
// with nothing to show for it, the sign-ins going through as before. An empty issuer is refused when
// the endpoint is initialized, as WithIssuers' is.
func WithOidcIssuer(issuer string) Option {
	return func(config *Config) {
		config.Issuers = []string{issuer}
		config.RequireNonce = true
	}
}
