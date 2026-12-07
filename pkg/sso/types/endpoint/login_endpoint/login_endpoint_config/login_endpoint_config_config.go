package login_endpoint_config

import (
	"time"

	"github.com/altshiftab/authentication_go/pkg/sso/types/endpoint/callback_endpoint/callback_endpoint_config"
)

var (
	DefaultCallbackCookieName = callback_endpoint_config.DefaultCallbackCookieName
	DefaultOauthFlowDuration  = 8 * time.Minute
)

type Config struct {
	CallbackCookieName   string
	OauthFlowDuration    time.Duration
	Nonce                bool
	AllowedRedirectHosts []string
}

type Option func(*Config)

func New(options ...Option) *Config {
	config := &Config{
		CallbackCookieName: DefaultCallbackCookieName,
		OauthFlowDuration:  DefaultOauthFlowDuration,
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
// is unaffected; callback_endpoint_config.WithRequireNonce refuses an ID token without it.
func WithNonce(nonce bool) Option {
	return func(config *Config) {
		config.Nonce = nonce
	}
}

// WithAllowedRedirectHosts holds where the browser may be sent once signed in to these hosts,
// matched exactly, in place of every host of the endpoint's registered domain. A login serving one
// tenant under a domain it shares with others names the tenant's own hosts, so that a sign-in at it
// cannot be sent on to another tenant's.
func WithAllowedRedirectHosts(hosts ...string) Option {
	return func(config *Config) {
		config.AllowedRedirectHosts = hosts
	}
}
