package navigation_refresh_handler_config

import (
	"context"
	"database/sql"
	"time"

	"github.com/altshiftab/authentication_go/pkg/database"
	authenticationPkg "github.com/altshiftab/authentication_go/pkg/database/types/authentication"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/request_parser/redirector/redirector_config"
)

var (
	DefaultSessionDuration = 15 * time.Minute
	// DefaultRedirectParameterName is taken from the redirector rather than written out again: it
	// is the redirector on the other service that puts the parameter there, so the two names have
	// to agree or nothing is ever sent back.
	DefaultRedirectParameterName       = redirector_config.DefaultParameterName
	DefaultSelectRefreshAuthentication = database.SelectRefreshAuthentication
)

type Config struct {
	SessionDuration             time.Duration
	RedirectParameterName       string
	SelectRefreshAuthentication func(ctx context.Context, id string, database *sql.DB) (*authenticationPkg.Authentication, error)
	// AllowedRedirectHosts and AllowedRedirectDomains, where either is set, are where a renewed
	// session may be sent on to in place of every host under the session cookie's domain: the hosts
	// exactly, and the domains with every name under them. Empty by default.
	AllowedRedirectHosts   []string
	AllowedRedirectDomains []string
	// RestrictRedirectHosts is a config WithAllowedRedirectHosts or WithAllowedRedirectDomains was
	// given, whose hosts or domains the handler then holds to be named even where none are.
	RestrictRedirectHosts bool
}

type Option func(*Config)

func New(options ...Option) *Config {
	config := &Config{
		SessionDuration:             DefaultSessionDuration,
		RedirectParameterName:       DefaultRedirectParameterName,
		SelectRefreshAuthentication: DefaultSelectRefreshAuthentication,
	}
	for _, option := range options {
		option(config)
	}

	return config
}

func WithSessionDuration(sessionDuration time.Duration) Option {
	return func(config *Config) {
		config.SessionDuration = sessionDuration
	}
}

func WithRedirectParameterName(redirectParameterName string) Option {
	return func(config *Config) {
		config.RedirectParameterName = redirectParameterName
	}
}

func WithSelectRefreshAuthentication(selectRefreshAuthentication func(ctx context.Context, id string, database *sql.DB) (*authenticationPkg.Authentication, error)) Option {
	return func(config *Config) {
		config.SelectRefreshAuthentication = selectRefreshAuthentication
	}
}

// WithAllowedRedirectHosts holds the targets a renewed session is sent on to: these hosts exactly,
// beside any domains WithAllowedRedirectDomains names, in place of every host under the session
// cookie's domain. A service whose cookie domain is shared with what its sign-in must not lead to
// names the same hosts here as it does for the sign-in's start
// (login_endpoint_config.WithAllowedRedirectHosts): the sign-in page this is attached to is a way
// out as much as the sign-in is. A target outside them is not followed, and the page is served.
// The handler refuses to start with no hosts or domains named, so that a list read from an unset
// setting does not open the cookie's domain up again.
func WithAllowedRedirectHosts(hosts ...string) Option {
	return func(config *Config) {
		config.AllowedRedirectHosts = hosts
		config.RestrictRedirectHosts = true
	}
}

// WithAllowedRedirectDomains holds the targets a renewed session is sent on to: these domains and
// every name under them, beside any hosts WithAllowedRedirectHosts names; see
// WithAllowedRedirectHosts.
func WithAllowedRedirectDomains(domains ...string) Option {
	return func(config *Config) {
		config.AllowedRedirectDomains = domains
		config.RestrictRedirectHosts = true
	}
}
