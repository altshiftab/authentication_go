package tenant

import (
	"errors"
	"testing"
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
