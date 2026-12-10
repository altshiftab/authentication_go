package id_token_endpoint_config

import "github.com/altshiftab/authentication_go/pkg/log_options"

var (
	DefaultRequireOrganization = false
)

type Config struct {
	// RequireOrganization refuses accounts that belong to no organization: personal accounts, which
	// no organization administers and on which therefore no authentication policy can be required.
	// Google omits the hosted domain for them; Microsoft places them in a fixed consumer tenant,
	// which the claims report as no organization.
	//
	// It mirrors the option of the same name on the authorization code flow's callback. A
	// deployment that requires an organization there and not here would refuse a personal account
	// at one route and admit it at the other, which is the same sign-in either way.
	RequireOrganization bool

	// Log is what the endpoint's audit lines say about the person they concern, and what the
	// service adds to them; see log_options. Empty by default: an id, and no address at all.
	Log *log_options.Config

	// ReturnUrlDomain, where set, has the endpoint take an optional "redirect" query parameter:
	// where the browser goes once signed in, an https URL under this registered domain (or an http
	// one on this machine, where the domain is localhost's). The endpoint does not send the browser
	// there; the page does. It is handed to the session manager for a sign-in by an address with
	// no account, which may answer differently by where the sign-in leads (see
	// session_manager_config.SignIn.ReturnUrl). Empty by default: the endpoint takes no query
	// parameters at all.
	ReturnUrlDomain string

	// AllowedReturnUrlHosts and AllowedReturnUrlDomains, where either is set, are what a return
	// URL's host may be in place of every host of ReturnUrlDomain: the hosts exactly, and the
	// domains with every name under them. Empty by default.
	AllowedReturnUrlHosts   []string
	AllowedReturnUrlDomains []string
	// RestrictReturnUrlHosts is a config WithAllowedReturnUrlHosts or WithAllowedReturnUrlDomains
	// was given, whose hosts or domains the endpoint then holds to be named even where none are.
	RestrictReturnUrlHosts bool
}

type Option func(*Config)

func New(options ...Option) *Config {
	config := &Config{
		Log:                 log_options.New(),
		RequireOrganization: DefaultRequireOrganization,
	}
	for _, option := range options {
		option(config)
	}

	return config
}

func WithRequireOrganization(requireOrganization bool) Option {
	return func(config *Config) {
		config.RequireOrganization = requireOrganization
	}
}

// WithLog sets what the endpoint's audit lines say about the person they concern, and what the
// service adds to them, from log_options' options.
func WithLog(options ...log_options.Option) Option {
	return func(config *Config) {
		config.Log = log_options.New(options...)
	}
}

// WithReturnUrlDomain has the endpoint take an optional "redirect" query parameter, under the
// registered domain; see Config.ReturnUrlDomain.
func WithReturnUrlDomain(domain string) Option {
	return func(config *Config) {
		config.ReturnUrlDomain = domain
	}
}

// WithAllowedReturnUrlHosts holds a return URL to these hosts exactly, beside any domains
// WithAllowedReturnUrlDomains names, in place of every host of the registered domain
// WithReturnUrlDomain names, which is still what has the endpoint take a return URL at all. A page
// sends the browser to the return URL the endpoint took, so the endpoint names what the service's
// sign-in may lead to, as login_endpoint_config.WithAllowedRedirectHosts does for the sign-in's
// start. The endpoint refuses to start with no hosts or domains named, so that a list read from an
// unset setting does not open the registered domain up again.
func WithAllowedReturnUrlHosts(hosts ...string) Option {
	return func(config *Config) {
		config.AllowedReturnUrlHosts = hosts
		config.RestrictReturnUrlHosts = true
	}
}

// WithAllowedReturnUrlDomains holds a return URL to these domains and every name under them, beside
// any hosts WithAllowedReturnUrlHosts names; see WithAllowedReturnUrlHosts.
func WithAllowedReturnUrlDomains(domains ...string) Option {
	return func(config *Config) {
		config.AllowedReturnUrlDomains = domains
		config.RestrictReturnUrlHosts = true
	}
}
