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
