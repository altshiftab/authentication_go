package login_endpoint_config

import (
	"context"
	"database/sql"
	"time"

	"github.com/altshiftab/authentication_go/pkg/database"
	"github.com/altshiftab/authentication_go/pkg/database/types/oauth_flow"
	"github.com/altshiftab/authentication_go/pkg/sso/types/endpoint/callback_endpoint/callback_endpoint_config"
)

var (
	DefaultCallbackCookieName = callback_endpoint_config.DefaultCallbackCookieName
	DefaultOauthFlowDuration  = 8 * time.Minute
	DefaultInsertOauthFlow    = database.InsertOauthFlow
)

type Config struct {
	CallbackCookieName     string
	OauthFlowDuration      time.Duration
	Nonce                  bool
	AllowedRedirectHosts   []string
	AllowedRedirectDomains []string
	// RestrictRedirectHosts is a config WithAllowedRedirectHosts or WithAllowedRedirectDomains was
	// given, whose hosts or domains the endpoint then holds to be named even where none are.
	RestrictRedirectHosts bool
	InsertOauthFlow       func(ctx context.Context, state string, codeVerifier string, redirectUrl string, expirationDuration time.Duration, database *sql.DB) (*oauth_flow.Flow, error)
}

type Option func(*Config)

func New(options ...Option) *Config {
	config := &Config{
		CallbackCookieName: DefaultCallbackCookieName,
		OauthFlowDuration:  DefaultOauthFlowDuration,
		InsertOauthFlow:    DefaultInsertOauthFlow,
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

func WithOauthFlowDuration(oauthFlowDuration time.Duration) Option {
	return func(config *Config) {
		config.OauthFlowDuration = oauthFlowDuration
	}
}

// WithNonce has the authorization request carry a nonce, derived from the flow's code verifier, for
// the provider to write into the ID token and the callback to compare. A provider that ignores one
// is unaffected; callback_endpoint_config.WithRequireNonce refuses an ID token without it, and
// callback_endpoint_config.WithOidcIssuer does so with the issuer checks.
func WithNonce(nonce bool) Option {
	return func(config *Config) {
		config.Nonce = nonce
	}
}

// WithAllowedRedirectHosts holds where the browser may be sent once signed in to these hosts,
// matched exactly, in place of every host of the endpoint's registered domain. A login serving one
// tenant under a domain it shares with others names the tenant's own hosts, so that a sign-in at it
// cannot be sent on to another tenant's. A host is a name alone, without a port, in any case; the
// endpoint refuses to start with none, or with one that is not a name.
func WithAllowedRedirectHosts(hosts ...string) Option {
	return func(config *Config) {
		config.AllowedRedirectHosts = hosts
		config.RestrictRedirectHosts = true
	}
}

// WithAllowedRedirectDomains holds where the browser may be sent once signed in to these domains
// and every name under them, beside any hosts WithAllowedRedirectHosts names, in place of every
// host of the endpoint's registered domain. A login serving many tenants names the domains their
// hosts sit under, which come and go with the tenants, and leaves out whatever else the registered
// domain holds. A domain is a name alone, as a host is; the endpoint refuses to start with none
// named, or with one that is not a name.
func WithAllowedRedirectDomains(domains ...string) Option {
	return func(config *Config) {
		config.AllowedRedirectDomains = domains
		config.RestrictRedirectHosts = true
	}
}

// WithInsertOauthFlow keeps a sign-in's flow -- its state, code verifier and where the browser goes
// after -- where the callback's callback_endpoint_config.WithPopOauthFlow finds it, in place of the
// oauth_flow table.
func WithInsertOauthFlow(insertOauthFlow func(ctx context.Context, state string, codeVerifier string, redirectUrl string, expirationDuration time.Duration, database *sql.DB) (*oauth_flow.Flow, error)) Option {
	return func(config *Config) {
		config.InsertOauthFlow = insertOauthFlow
	}
}
