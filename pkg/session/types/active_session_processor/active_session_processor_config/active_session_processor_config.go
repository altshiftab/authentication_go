package active_session_processor_config

import (
	"context"
	"database/sql"

	"github.com/altshiftab/authentication_go/pkg/database"
	authenticationPkg "github.com/altshiftab/authentication_go/pkg/database/types/authentication"
)

// DefaultSelectAuthentication is the refresh's own read: the authentication joined to its account
// and tenant, which is everything the check needs in one round trip.
var DefaultSelectAuthentication = database.SelectRefreshAuthentication

type Config struct {
	SelectAuthentication func(ctx context.Context, id string, database *sql.DB) (*authenticationPkg.Authentication, error)
	TenantId             string
	TenantName           string
	// FixedTenant is a processor WithTenant was given, whose id and name active_session_processor.New
	// then holds to be set even where both are empty.
	FixedTenant bool
}

type Option func(*Config)

func New(options ...Option) *Config {
	config := &Config{
		SelectAuthentication: DefaultSelectAuthentication,
	}
	for _, option := range options {
		option(config)
	}

	return config
}

func WithSelectAuthentication(selectAuthentication func(ctx context.Context, id string, database *sql.DB) (*authenticationPkg.Authentication, error)) Option {
	return func(config *Config) {
		config.SelectAuthentication = selectAuthentication
	}
}

// WithTenant sets the tenant the token passed on carries, and the authorizer's tenant question is
// asked of: the processor of a login serving one tenant alone, configured as its session manager
// is. Without it, the account is taken to be of no tenant. active_session_processor.New refuses an id or a name left
// empty, and an id with a colon in it.
func WithTenant(id string, name string) Option {
	return func(config *Config) {
		config.TenantId = id
		config.TenantName = name
		config.FixedTenant = true
	}
}
