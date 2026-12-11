package account

import (
	"time"

	"github.com/altshiftab/authentication_go/pkg/database/types/tenant"
)

type Account struct {
	Id           string     `json:"id" postgres:"id,primarykey,type:uuid,default:gen_random_uuid()"`
	Name         string     `json:"name" postgres:"name,default:''"`
	EmailAddress string     `json:"email_address" postgres:"email_address,unique,type:citext,check:(email_address ~* '^[A-Za-z0-9._+%-]+@[A-Za-z0-9.-]+[.][A-Za-z]+$')"`
	CreatedAt    *time.Time `json:"created_at" postgres:"created_at,default:now()"`
	Locked       bool       `json:"locked" postgres:"locked,default:false"`
	// Tenant is the tenant the account belongs to, as a service answering for a tenant's accounts
	// names it; it is no column, and nothing here reads or writes it. An account belongs to a tenant
	// by being in the database of that tenant's login, and a session is for the tenant the service
	// minting it is configured with. Its key keeps the name the tenant had before, customer, under
	// which services read it.
	Tenant *tenant.Tenant `json:"customer,omitzero" postgres:"-"`
	Roles  []string       `json:"roles" postgres:"roles"`
}
