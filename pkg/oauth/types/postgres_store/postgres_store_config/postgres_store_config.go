package postgres_store_config

type Config struct {
	// Identity is a store that keeps identity requests and their codes, and reads sign-ins for them;
	// see WithIdentity.
	Identity bool
	// Accountless is a store that keeps accountless codes; see WithAccountless.
	Accountless bool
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

// WithAccountless has the store keep the codes of identity requests answered for someone without an
// account (oauth.AuthorizationCode's Accountless), in the table
// oauth_authorization.OauthAccountlessAuthorizationCode declares, and look there too for a code
// being redeemed. Regenerate the schema and apply it before turning this on. Off, the store refuses
// such a code with oauth.ErrAccountlessNotKept.
func WithAccountless(accountless bool) Option {
	return func(config *Config) {
		config.Accountless = accountless
	}
}
