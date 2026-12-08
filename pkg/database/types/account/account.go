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
	// Tenant is the tenant the account belongs to, where it belongs to one. Its column and its key
	// keep the name the tenant had before, customer: services read it under that name from the
	// accounts of a login serving every tenant.
	Tenant *tenant.Tenant `json:"customer" postgres:"customer,nullable"`
	Roles  []string       `json:"roles" postgres:"roles"`
}
