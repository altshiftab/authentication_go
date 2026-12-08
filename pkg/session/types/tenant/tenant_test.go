package tenant

import (
	"errors"
	"testing"

	accountPkg "github.com/altshiftab/authentication_go/pkg/database/types/account"
	databaseTenant "github.com/altshiftab/authentication_go/pkg/database/types/tenant"
)

func TestNew(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name       string
		id         string
		tenantName string
		wantErr    bool
		wantColon  bool
	}{
		{name: "valid", id: "acme", tenantName: "Acme AB"},
		{name: "a colon in the name", id: "acme", tenantName: "Acme: the company"},
		{name: "empty id", id: "", tenantName: "Acme AB", wantErr: true},
		{name: "empty name", id: "acme", tenantName: "", wantErr: true},
		{name: "a colon in the id", id: "ac:me", tenantName: "Acme AB", wantErr: true, wantColon: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := New(testCase.id, testCase.tenantName)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, testCase.wantErr)
			}
			if errors.Is(err, ErrColonInId) != testCase.wantColon {
				t.Errorf("err = %v, want ErrColonInId: %v", err, testCase.wantColon)
			}
			if testCase.wantErr {
				return
			}
			if got == nil || got.Id != testCase.id || got.Name != testCase.tenantName {
				t.Errorf("got %+v, want %q and %q", got, testCase.id, testCase.tenantName)
			}
		})
	}
}

func TestTenant_AuthorizedParty(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		tenant *Tenant
		want   string
	}{
		{name: "no tenant", tenant: nil, want: ""},
		{name: "a tenant", tenant: &Tenant{Id: "acme", Name: "Acme AB"}, want: "acme:Acme AB"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := testCase.tenant.AuthorizedParty(); got != testCase.want {
				t.Errorf("got %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestOf(t *testing.T) {
	t.Parallel()

	fixed := &Tenant{Id: "acme", Name: "Acme AB"}

	testCases := []struct {
		name    string
		fixed   *Tenant
		account *accountPkg.Account
		want    *Tenant
		wantErr bool
	}{
		{
			name:    "the account's tenant",
			account: &accountPkg.Account{Tenant: &databaseTenant.Tenant{Id: "cust-id", Name: "Tenant"}},
			want:    &Tenant{Id: "cust-id", Name: "Tenant"},
		},
		{
			name:    "no tenant and no fixed tenant",
			account: &accountPkg.Account{},
			want:    nil,
		},
		{
			name:    "the fixed tenant for an account of no tenant",
			fixed:   fixed,
			account: &accountPkg.Account{},
			want:    fixed,
		},
		{
			name:    "the fixed tenant over the account's tenant",
			fixed:   fixed,
			account: &accountPkg.Account{Tenant: &databaseTenant.Tenant{Id: "cust-id", Name: "Tenant"}},
			want:    fixed,
		},
		{
			name:    "a tenant of no id",
			account: &accountPkg.Account{Tenant: &databaseTenant.Tenant{Name: "Tenant"}},
			wantErr: true,
		},
		{
			name:    "a tenant of no name",
			account: &accountPkg.Account{Tenant: &databaseTenant.Tenant{Id: "cust-id"}},
			wantErr: true,
		},
		{
			name:    "no account",
			account: nil,
			wantErr: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := Of(testCase.fixed, testCase.account)
			if (err != nil) != testCase.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, testCase.wantErr)
			}
			if got.AuthorizedParty() != testCase.want.AuthorizedParty() {
				t.Errorf("got %+v, want %+v", got, testCase.want)
			}
		})
	}
}
