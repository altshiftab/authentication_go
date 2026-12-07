package authentication

import (
	"time"

	"github.com/altshiftab/authentication_go/pkg/database/types/account"
)

type Authentication struct {
	Id               string           `postgres:"id,primarykey,type:uuid,default:gen_random_uuid()"`
	Account          *account.Account `postgres:"account,ondelete:CASCADE"`
	IdTokenHash      []byte           `postgres:"id_token_hash,unique,nullable"`
	DbscPublicKey    []byte           `postgres:"dbsc_public_key,nullable"`
	CreatedAt        *time.Time       `postgres:"created_at"`
	ExpiresAt        *time.Time       `postgres:"expires_at"`
	Ended            bool             `postgres:"ended,default:false"`
	EndedAt          *time.Time       `postgres:"ended_at,nullable"`
	IpAddress        string           `postgres:"ip_address,type:inet,nullable"`
	IpAddressCountry string           `postgres:"ip_address_country,nullable"`
	IpAddressCity    string           `postgres:"ip_address_city,nullable"`
	UserAgent        string           `postgres:"user_agent,nullable"`
	// SessionExpiresAt is when the session token a device bound session last received expires: when
	// the session began to sit idle, which its refresh is measured against, since it presents no
	// token of its own. Recorded when the session is bound and at every refresh.
	SessionExpiresAt *time.Time `postgres:"session_expires_at,nullable"`
	// EmailAddress is the account's address when the authentication was made, and MethodReferences
	// the methods it was made by as an "amr" claim names them: the service's own first, then those
	// the identity provider stated it used. They are what an OpenID provider's ID tokens state of a
	// sign-in, and are recorded only where the session manager is configured to; see
	// session_manager_config.WithRecordAuthenticationDetails.
	EmailAddress     string   `postgres:"email_address,nullable"`
	MethodReferences []string `postgres:"method_references,nullable"`
}

// Details are what of a sign-in is recorded with its authentication where the session manager is
// configured to: see Authentication.EmailAddress and Authentication.MethodReferences.
type Details struct {
	EmailAddress     string
	MethodReferences []string
}

// ClientMetadata holds request-derived client information persisted alongside an
// authentication. It is extracted from the HTTP context (see the session
// manager) and passed to InsertAuthentication.
type ClientMetadata struct {
	IpAddress        string
	IpAddressCountry string
	IpAddressCity    string
	UserAgent        string
}
