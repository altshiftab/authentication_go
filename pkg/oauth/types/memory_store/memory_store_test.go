package memory_store

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/altshiftab/authentication_go/pkg/oauth"
	oauthTesting "github.com/altshiftab/authentication_go/pkg/oauth/testing"
)

const accountId = "an-account"

func TestStore_Contract(t *testing.T) {
	t.Parallel()

	store := New(accountId, "a-locked-account")
	store.LockAccount("a-locked-account")
	oauthTesting.StoreContract(t, store, accountId, "a-locked-account")
}

//nolint:tparallel // The contract's group is serial so that it has run when IdentityContract returns.
func TestStore_IdentityContract(t *testing.T) {
	t.Parallel()

	oauthTesting.IdentityContract(t, New(accountId), accountId)
}

//nolint:tparallel // As above.
func TestStore_AccountlessContract(t *testing.T) {
	t.Parallel()

	oauthTesting.AccountlessContract(t, New(accountId), accountId)
}

func TestStore_ActiveAuthentication(t *testing.T) {
	t.Parallel()

	signedIn := &oauth.Authentication{
		EmailAddress:        "member@example.com",
		AccountEmailAddress: "member@example.com",
		MethodReferences:    []string{"ext"},
		AuthenticatedAt:     time.Now().Truncate(time.Second),
	}

	testCases := []struct {
		name             string
		authenticationId string
		lock             bool
		end              bool
		want             *oauth.Authentication
	}{
		{name: "an active sign-in", authenticationId: "an-authentication", want: signedIn},
		{name: "a sign-in never made", authenticationId: "another-authentication"},
		{name: "an ended sign-in", authenticationId: "an-authentication", end: true},
		{name: "a sign-in of a locked account", authenticationId: "an-authentication", lock: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			store := New(accountId)
			store.AddAuthentication(accountId, "an-authentication", signedIn)
			if testCase.end {
				store.EndAuthentication(accountId, "an-authentication")
			}
			if testCase.lock {
				store.LockAccount(accountId)
			}

			got, err := store.ActiveAuthentication(t.Context(), accountId, testCase.authenticationId)
			if testCase.want == nil {
				if !errors.Is(err, oauth.ErrNotFound) {
					t.Errorf("%s: %+v, %v, want ErrNotFound", testCase.name, got, err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, testCase.want) {
				t.Errorf("%s: %+v, %v, want %+v", testCase.name, got, err, testCase.want)
			}
		})
	}
}

func TestStore_AccountActive(t *testing.T) {
	t.Parallel()

	store := New(accountId)
	testCases := []struct {
		name      string
		accountId string
		lock      bool
		want      bool
	}{
		{name: "a known account", accountId: accountId, want: true},
		{name: "an unknown account", accountId: "another-account"},
		{name: "a locked account", accountId: accountId, lock: true},
	}
	for _, testCase := range testCases {
		if testCase.lock {
			store.LockAccount(testCase.accountId)
		}
		if active, err := store.AccountActive(t.Context(), testCase.accountId); err != nil || active != testCase.want {
			t.Errorf("%s: active %t, %v, want %t", testCase.name, active, err, testCase.want)
		}
	}
}
