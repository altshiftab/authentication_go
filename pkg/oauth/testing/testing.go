// Package testing holds what tests of the OAuth authorization server share: the behaviour every
// store must have, as a test any of them can be run through.
package testing

import (
	"crypto/rand"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/altshiftab/authentication_go/pkg/oauth"
)

// errRefused is what the contract's grant check refuses with.
var errRefused = errors.New("refused by the check")

const (
	contractClientId      = "a-client"
	contractCodeChallenge = "a-challenge"
	contractResource      = "https://resource.example/mcp"
	contractScope         = "vocab"
	contractRedirectUri   = "https://client.example/cb"
)

// StoreContract runs the store through what the authorization server relies on: requests and
// codes are had once, a refresh token is spent once, and a spent one coming back revokes its grant.
// accountId is an account the store knows and that is active, and lockedAccountId one it knows and
// that is locked. The cases run in parallel with one another, as the endpoints use the store.
func StoreContract(t *testing.T, store oauth.Store, accountId string, lockedAccountId string) {
	t.Helper()

	now := time.Now().Truncate(time.Second)

	// The codes and tokens of this run, apart from any an earlier run left in the same store.
	run := rand.Text()
	hash := func(secret string) []byte { return oauth.HashSecret(run + secret) }

	// One group, which returns once every case in it has: the cases are run in parallel, and run
	// after their parent returns, and the store is for the caller to close once this one does.
	t.Run("store contract", func(t *testing.T) {
		t.Run("an authorization request is had once", func(t *testing.T) {
			t.Parallel()

			id, err := store.InsertAuthorizationRequest(t.Context(), &oauth.AuthorizationRequest{
				AccountId: accountId, ClientId: contractClientId, ClientName: "A client", RedirectUri: contractRedirectUri,
				State: "a-state", CodeChallenge: contractCodeChallenge, Resource: contractResource, Scope: contractScope,
				ExpiresAt: now.Add(5 * time.Minute),
			})
			if err != nil || id == "" {
				t.Fatalf("insert authorization request: %q, %v", id, err)
			}

			request, err := store.PopAuthorizationRequest(t.Context(), id)
			if err != nil || request == nil {
				t.Fatalf("pop authorization request: %v, %v", request, err)
			}
			if request.Id != id || request.AccountId != accountId || request.State != "a-state" || request.Resource != contractResource ||
				!request.ExpiresAt.Equal(now.Add(5*time.Minute)) {
				t.Errorf("popped %+v", request)
			}

			if _, err := store.PopAuthorizationRequest(t.Context(), id); !errors.Is(err, oauth.ErrNotFound) {
				t.Errorf("popped again: %v, want ErrNotFound", err)
			}
		})

		t.Run("an authorization code is redeemed once", func(t *testing.T) {
			t.Parallel()

			codeHash := hash("a-code")
			if err := store.InsertAuthorizationCode(t.Context(), codeHash, &oauth.AuthorizationCode{
				AccountId: accountId, ClientId: contractClientId, RedirectUri: contractRedirectUri, CodeChallenge: contractCodeChallenge,
				Resource: contractResource, Scope: contractScope, ExpiresAt: now.Add(time.Minute),
			}); err != nil {
				t.Fatalf("insert authorization code: %v", err)
			}

			code, err := store.PopAuthorizationCode(t.Context(), codeHash)
			if err != nil || code == nil || code.AccountId != accountId || code.CodeChallenge != contractCodeChallenge {
				t.Fatalf("pop authorization code: %+v, %v", code, err)
			}
			if _, err := store.PopAuthorizationCode(t.Context(), codeHash); !errors.Is(err, oauth.ErrNotFound) {
				t.Errorf("redeemed again: %v, want ErrNotFound", err)
			}
			if _, err := store.PopAuthorizationCode(t.Context(), hash("never-issued")); !errors.Is(err, oauth.ErrNotFound) {
				t.Errorf("a code never issued: %v, want ErrNotFound", err)
			}
		})

		newGrant := func(t *testing.T, refreshTokenHash []byte, expiresAt time.Time) string {
			t.Helper()
			id, err := store.InsertGrant(t.Context(), &oauth.Grant{
				AccountId: accountId, ClientId: contractClientId, Resource: contractResource, Scope: contractScope, CreatedAt: now,
			}, refreshTokenHash, expiresAt)
			if err != nil || id == "" {
				t.Fatalf("insert grant: %q, %v", id, err)
			}
			return id
		}

		t.Run("a refresh token is spent once, its successor in its place", func(t *testing.T) {
			t.Parallel()

			first, second, third := hash("rt-1"), hash("rt-2"), hash("rt-3")
			grantId := newGrant(t, first, now.Add(time.Hour))

			grant, err := store.RotateRefreshToken(t.Context(), first, second, now.Add(time.Hour), now, nil)
			if err != nil || grant == nil || grant.Id != grantId || grant.AccountId != accountId || grant.Resource != contractResource {
				t.Fatalf("rotate: %+v, %v", grant, err)
			}
			if _, err := store.RotateRefreshToken(t.Context(), second, third, now.Add(time.Hour), now, nil); err != nil {
				t.Fatalf("rotate the successor: %v", err)
			}
		})

		t.Run("a spent refresh token coming back revokes the grant", func(t *testing.T) {
			t.Parallel()

			first, second, third, fourth := hash("rr-1"), hash("rr-2"), hash("rr-3"), hash("rr-4")
			newGrant(t, first, now.Add(time.Hour))

			if _, err := store.RotateRefreshToken(t.Context(), first, second, now.Add(time.Hour), now, nil); err != nil {
				t.Fatalf("rotate: %v", err)
			}
			if _, err := store.RotateRefreshToken(t.Context(), first, third, now.Add(time.Hour), now, nil); !errors.Is(err, oauth.ErrRefreshTokenReused) {
				t.Fatalf("the spent token again: %v, want ErrRefreshTokenReused", err)
			}
			// The successor, which the client may hold, goes with the grant.
			if _, err := store.RotateRefreshToken(t.Context(), second, fourth, now.Add(time.Hour), now, nil); !errors.Is(err, oauth.ErrNotFound) {
				t.Errorf("the successor after the grant was revoked: %v, want ErrNotFound", err)
			}
		})

		t.Run("a refused check leaves the refresh token unspent", func(t *testing.T) {
			t.Parallel()

			token, successor := hash("rc-1"), hash("rc-2")
			grantId := newGrant(t, token, now.Add(time.Hour))

			var checked *oauth.Grant
			_, err := store.RotateRefreshToken(t.Context(), token, successor, now.Add(time.Hour), now, func(grant *oauth.Grant) error {
				checked = grant
				return errRefused
			})
			if !errors.Is(err, errRefused) {
				t.Fatalf("rotate refused: %v, want the check's error", err)
			}
			if checked == nil || checked.Id != grantId || checked.AccountId != accountId || checked.Resource != contractResource {
				t.Errorf("checked %+v", checked)
			}
			// The successor was never recorded, and the token is as it was.
			if _, err := store.RotateRefreshToken(t.Context(), successor, hash("rc-3"), now.Add(time.Hour), now, nil); !errors.Is(err, oauth.ErrNotFound) {
				t.Errorf("the successor of a refused rotation: %v, want ErrNotFound", err)
			}
			if _, err := store.RotateRefreshToken(t.Context(), token, successor, now.Add(time.Hour), now, nil); err != nil {
				t.Errorf("rotate after the refusal: %v", err)
			}
		})

		t.Run("a refresh token presented twice at once renews once", func(t *testing.T) {
			t.Parallel()

			token := hash("rx-1")
			newGrant(t, token, now.Add(time.Hour))

			successors := [][]byte{hash("rx-2"), hash("rx-3")}
			errs := make([]error, len(successors))
			var group sync.WaitGroup
			for i, successor := range successors {
				group.Go(func() {
					_, errs[i] = store.RotateRefreshToken(t.Context(), token, successor, now.Add(time.Hour), now, nil)
				})
			}
			group.Wait()

			renewed, reused := 0, 0
			for _, err := range errs {
				switch {
				case err == nil:
					renewed++
				case errors.Is(err, oauth.ErrRefreshTokenReused):
					reused++
				default:
					t.Errorf("rotate: %v", err)
				}
			}
			if renewed != 1 || reused != 1 {
				t.Fatalf("%d renewed, %d reused, want one of each", renewed, reused)
			}
			// The grant went with the second, and its one successor with it.
			for _, successor := range successors {
				if _, err := store.RotateRefreshToken(t.Context(), successor, hash("rx-4"), now.Add(time.Hour), now, nil); !errors.Is(err, oauth.ErrNotFound) {
					t.Errorf("a successor after the grant was revoked: %v, want ErrNotFound", err)
				}
			}
		})

		t.Run("a revoked refresh token renews nothing", func(t *testing.T) {
			t.Parallel()

			token := hash("rv-1")
			newGrant(t, token, now.Add(time.Hour))
			if err := store.RevokeRefreshToken(t.Context(), token); err != nil {
				t.Fatalf("revoke: %v", err)
			}
			if _, err := store.RotateRefreshToken(t.Context(), token, hash("rv-2"), now.Add(time.Hour), now, nil); !errors.Is(err, oauth.ErrNotFound) {
				t.Errorf("a revoked token: %v, want ErrNotFound", err)
			}
			if err := store.RevokeRefreshToken(t.Context(), hash("rv-never")); err != nil {
				t.Errorf("revoke a token never issued: %v, want nothing", err)
			}
		})

		t.Run("an unknown request id is not found", func(t *testing.T) {
			t.Parallel()

			for _, id := range []string{"never-made", "00000000-0000-0000-0000-000000000000"} {
				if _, err := store.PopAuthorizationRequest(t.Context(), id); !errors.Is(err, oauth.ErrNotFound) {
					t.Errorf("pop %q: %v, want ErrNotFound", id, err)
				}
			}
		})

		t.Run("an expired or unknown refresh token renews nothing", func(t *testing.T) {
			t.Parallel()

			expired := hash("re-1")
			newGrant(t, expired, now.Add(-time.Minute))
			if _, err := store.RotateRefreshToken(t.Context(), expired, hash("re-2"), now.Add(time.Hour), now, nil); !errors.Is(err, oauth.ErrNotFound) {
				t.Errorf("an expired token: %v, want ErrNotFound", err)
			}
			if _, err := store.RotateRefreshToken(t.Context(), hash("re-never"), hash("re-3"), now.Add(time.Hour), now, nil); !errors.Is(err, oauth.ErrNotFound) {
				t.Errorf("a token never issued: %v, want ErrNotFound", err)
			}
		})

		t.Run("a locked account's refresh token renews nothing and is left unspent", func(t *testing.T) {
			t.Parallel()

			token := hash("rl-1")
			if _, err := store.InsertGrant(t.Context(), &oauth.Grant{
				AccountId: lockedAccountId, ClientId: contractClientId, Resource: contractResource, Scope: contractScope, CreatedAt: now,
			}, token, now.Add(time.Hour)); err != nil {
				t.Fatalf("insert grant: %v", err)
			}

			checked := false
			check := func(*oauth.Grant) error {
				checked = true
				return nil
			}
			// Twice: a token the first spent would be reused the second time.
			for range 2 {
				if _, err := store.RotateRefreshToken(t.Context(), token, hash("rl-2"), now.Add(time.Hour), now, check); !errors.Is(err, oauth.ErrAccountInactive) {
					t.Fatalf("rotate: %v, want ErrAccountInactive", err)
				}
			}
			if checked {
				t.Error("the check was asked of a locked account's grant")
			}
		})

		t.Run("the account is active, and the locked one is not", func(t *testing.T) {
			t.Parallel()

			if active, err := store.AccountActive(t.Context(), accountId); err != nil || !active {
				t.Errorf("account active: %t, %v", active, err)
			}
			if active, err := store.AccountActive(t.Context(), lockedAccountId); err != nil || active {
				t.Errorf("locked account active: %t, %v", active, err)
			}
		})
	})
}

// IdentityContract runs a store that keeps identities through what the authorization server relies
// on of one: an identity request and its code are had back with their identity whole and their
// resource empty, sharing nothing with what was inserted, and a request and a code for a resource
// with none. accountId is an account the store knows.
func IdentityContract(t *testing.T, store oauth.Store, accountId string) {
	t.Helper()

	now := time.Now().Truncate(time.Second)
	run := rand.Text()
	newIdentity := func() *oauth.Identity {
		return &oauth.Identity{
			Nonce:            "a-nonce",
			EmailAddress:     "member@example.com",
			MethodReferences: []string{"ext", "mfa"},
			AuthenticatedAt:  now.Add(-time.Hour),
		}
	}

	t.Run("identity contract", func(t *testing.T) {
		testCases := []struct {
			name     string
			identity *oauth.Identity
			resource string
			scope    string
		}{
			{name: "an identity request", identity: newIdentity(), scope: "openid email"},
			{
				// Neither nonce nor address: the client sent no nonce and asked no address.
				name: "an identity request stating the least",
				identity: &oauth.Identity{
					MethodReferences: []string{"ext"},
					AuthenticatedAt:  now.Add(-time.Hour),
				},
				scope: "openid",
			},
			{name: "a request for a resource", resource: contractResource, scope: contractScope},
		}

		for _, testCase := range testCases {
			t.Run(testCase.name, func(t *testing.T) {
				t.Parallel()

				inserted := testCase.identity.Clone()
				id, err := store.InsertAuthorizationRequest(t.Context(), &oauth.AuthorizationRequest{
					AccountId: accountId, ClientId: contractClientId, ClientName: "A client", RedirectUri: contractRedirectUri,
					CodeChallenge: contractCodeChallenge, Resource: testCase.resource, Scope: testCase.scope,
					ExpiresAt: now.Add(5 * time.Minute), Identity: inserted,
				})
				if err != nil || id == "" {
					t.Fatalf("%s: insert authorization request: %q, %v", testCase.name, id, err)
				}
				// What was inserted is the caller's to change after.
				if inserted != nil {
					inserted.MethodReferences[0] = "changed"
				}

				request, err := store.PopAuthorizationRequest(t.Context(), id)
				if err != nil || request == nil {
					t.Fatalf("%s: pop authorization request: %v, %v", testCase.name, request, err)
				}
				if request.Resource != testCase.resource || request.Scope != testCase.scope {
					t.Errorf("%s: popped resource %q and scope %q", testCase.name, request.Resource, request.Scope)
				}
				if !sameIdentity(request.Identity, testCase.identity) {
					t.Errorf("%s: popped request identity %+v, want %+v", testCase.name, request.Identity, testCase.identity)
				}

				codeHash := oauth.HashSecret(run + testCase.name)
				inserted = testCase.identity.Clone()
				if err := store.InsertAuthorizationCode(t.Context(), codeHash, &oauth.AuthorizationCode{
					AccountId: accountId, ClientId: contractClientId, RedirectUri: contractRedirectUri, CodeChallenge: contractCodeChallenge,
					Resource: testCase.resource, Scope: testCase.scope, ExpiresAt: now.Add(time.Minute), Identity: inserted,
				}); err != nil {
					t.Fatalf("%s: insert authorization code: %v", testCase.name, err)
				}
				if inserted != nil {
					inserted.MethodReferences[0] = "changed"
				}

				code, err := store.PopAuthorizationCode(t.Context(), codeHash)
				if err != nil || code == nil {
					t.Fatalf("%s: pop authorization code: %v, %v", testCase.name, code, err)
				}
				if code.Resource != testCase.resource || code.Scope != testCase.scope {
					t.Errorf("%s: popped code resource %q and scope %q", testCase.name, code.Resource, code.Scope)
				}
				if !sameIdentity(code.Identity, testCase.identity) {
					t.Errorf("%s: popped code identity %+v, want %+v", testCase.name, code.Identity, testCase.identity)
				}
			})
		}
	})
}

// AccountlessContract runs a store that keeps accountless codes through what the authorization server
// relies on of them: such a code is had once, still marked accountless, with whom it names and what
// its ID token states; a code for an account is never taken for one; and no accountless request is
// held. accountId is an account the store knows and that is active.
func AccountlessContract(t *testing.T, store oauth.Store, accountId string) {
	t.Helper()

	now := time.Now().Truncate(time.Second)
	run := rand.Text()
	identity := &oauth.Identity{
		Nonce:            "a-nonce",
		EmailAddress:     "member@example.com",
		MethodReferences: []string{"otp"},
		AuthenticatedAt:  now.Add(-time.Minute),
	}

	t.Run("accountless contract", func(t *testing.T) {
		testCases := []struct {
			name            string
			accountId       string
			identity        *oauth.Identity
			accountless     bool
			wantAccountless bool
		}{
			{name: "an accountless code", accountId: "a-member", identity: identity, accountless: true, wantAccountless: true},
			{name: "an identity code for an account", accountId: accountId, identity: identity},
			{name: "a code for a resource", accountId: accountId},
		}

		for _, testCase := range testCases {
			t.Run(testCase.name, func(t *testing.T) {
				t.Parallel()

				resource, scope := "", "openid email"
				if testCase.identity == nil {
					resource, scope = contractResource, contractScope
				}
				codeHash := oauth.HashSecret(run + testCase.name)
				if err := store.InsertAuthorizationCode(t.Context(), codeHash, &oauth.AuthorizationCode{
					AccountId: testCase.accountId, ClientId: contractClientId, RedirectUri: contractRedirectUri, CodeChallenge: contractCodeChallenge,
					Resource: resource, Scope: scope, ExpiresAt: now.Add(time.Minute), Identity: testCase.identity.Clone(), Accountless: testCase.accountless,
				}); err != nil {
					t.Fatalf("%s: insert authorization code: %v", testCase.name, err)
				}

				code, err := store.PopAuthorizationCode(t.Context(), codeHash)
				if err != nil || code == nil {
					t.Fatalf("%s: pop authorization code: %v, %v", testCase.name, code, err)
				}
				if code.Accountless != testCase.wantAccountless || code.AccountId != testCase.accountId || code.ClientId != contractClientId ||
					code.RedirectUri != contractRedirectUri || code.CodeChallenge != contractCodeChallenge || code.Resource != resource ||
					code.Scope != scope || !code.ExpiresAt.Equal(now.Add(time.Minute)) {
					t.Errorf("%s: popped %+v", testCase.name, code)
				}
				if !sameIdentity(code.Identity, testCase.identity) {
					t.Errorf("%s: popped identity %+v, want %+v", testCase.name, code.Identity, testCase.identity)
				}
				if _, err := store.PopAuthorizationCode(t.Context(), codeHash); !errors.Is(err, oauth.ErrNotFound) {
					t.Errorf("%s: popped again: %v, want ErrNotFound", testCase.name, err)
				}
			})
		}

		t.Run("an accountless request is not held", func(t *testing.T) {
			t.Parallel()

			_, err := store.InsertAuthorizationRequest(t.Context(), &oauth.AuthorizationRequest{
				AccountId: "a-member", ClientId: contractClientId, RedirectUri: contractRedirectUri, CodeChallenge: contractCodeChallenge,
				Scope: "openid", ExpiresAt: now.Add(5 * time.Minute), Identity: identity.Clone(), Accountless: true,
			})
			if !errors.Is(err, oauth.ErrAccountlessNotKept) {
				t.Errorf("insert accountless request: %v, want ErrAccountlessNotKept", err)
			}
		})
	})
}

// sameIdentity says whether the two state the same, their times compared as instants.
func sameIdentity(got *oauth.Identity, want *oauth.Identity) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	return got.Nonce == want.Nonce &&
		got.EmailAddress == want.EmailAddress &&
		reflect.DeepEqual(got.MethodReferences, want.MethodReferences) &&
		got.AuthenticatedAt.Equal(want.AuthenticatedAt)
}
