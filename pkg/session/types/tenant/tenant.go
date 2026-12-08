// Package tenant is the party a session is minted for, which a session token names in its
// authorized party claim as "<id>:<name>" and an authorizer restricted to one tenant holds it to.
//
// A login serving every tenant takes it from the tenant the account belongs to. A login serving one
// tenant alone fixes it: the accounts in its database are that tenant's members, and none of them
// names a tenant.
package tenant

import (
	"errors"
	"fmt"
	"strings"

	accountPkg "github.com/altshiftab/authentication_go/pkg/database/types/account"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
)

// ErrColonInId is a tenant id with a colon in it. A token's authorized party is split on its first
// colon, so such an id would be read back as a shorter one with the rest taken for the name.
var ErrColonInId = errors.New("the tenant id holds a colon")

type Tenant struct {
	Id   string
	Name string
}

// New is a tenant fixed by a service's configuration.
func New(id string, name string) (*Tenant, error) {
	if id == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("tenant id"))
	}

	if name == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("tenant name"))
	}

	if strings.Contains(id, ":") {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("%w: %q", ErrColonInId, id))
	}

	return &Tenant{Id: id, Name: name}, nil
}

// AuthorizedParty is the tenant as a token's authorized party claim names it, and empty for no
// tenant.
func (t *Tenant) AuthorizedParty() string {
	if t == nil {
		return ""
	}

	return t.Id + ":" + t.Name
}

// Of is the tenant a session of the account is minted for: the fixed one where the service has
// one, which stands for every account it signs in, and otherwise the tenant the account belongs to.
// It is nil for an account belonging to no tenant in a service with no fixed tenant.
func Of(fixed *Tenant, account *accountPkg.Account) (*Tenant, error) {
	if fixed != nil {
		return fixed, nil
	}

	if account == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("account"))
	}

	accountTenant := account.Tenant
	if accountTenant == nil {
		return nil, nil
	}

	if accountTenant.Id == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("account tenant id"))
	}

	if accountTenant.Name == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("account tenant name"))
	}

	return &Tenant{Id: accountTenant.Id, Name: accountTenant.Name}, nil
}
