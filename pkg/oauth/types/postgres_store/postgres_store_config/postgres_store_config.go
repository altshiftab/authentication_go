package postgres_store_config

type Config struct {
	// Identity is a store that keeps identity requests and their codes, and reads sign-ins for them;
	// see WithIdentity.
	Identity bool
}

type Option func(*Config)

func New(options ...Option) *Config {
	config := &Config{}
	for _, option := range options {
		option(config)
	}

	return config
}

// WithIdentity has the store keep what identity requests and their codes carry, in the columns
// oauth_authorization.OauthAuthorizationRequest and OauthAuthorizationCode declare for it, and read
// sign-ins from the authentication table's recorded details, which session_manager_config's
// WithRecordAuthenticationDetails records. Regenerate the schema and apply it before turning this
// on. Off, the store reads and writes the columns it did before them, and refuses an identity with
// oauth.ErrIdentityNotKept.
func WithIdentity(identity bool) Option {
	return func(config *Config) {
		config.Identity = identity
	}
}
