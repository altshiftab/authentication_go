package postgres_store

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	apiKeyTesting "github.com/altshiftab/authentication_go/pkg/api_key/testing"
	"github.com/altshiftab/authentication_go/pkg/database"
	authenticationPkg "github.com/altshiftab/authentication_go/pkg/database/types/authentication"
	"github.com/altshiftab/authentication_go/pkg/oauth"
	oauthTesting "github.com/altshiftab/authentication_go/pkg/oauth/testing"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/postgres_store/postgres_store_config"
	altshiftSqlTesting "github.com/altshiftab/utils_go/pkg/database/sql/testing"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
)

func TestMain(m *testing.M) {
	os.Exit(apiKeyTesting.Main(m, "postgres_store"))
}

// A rotation that waited for its rows sees an account locked while it waited, as it reads the account
// in a statement of its own once it has them; read in the locking statement, the account would be as
// it was before the wait.
func TestStore_RotateSeesAccountLockedDuringWait(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	account, err := apiKeyTesting.InsertAccount(ctx, db, apiKeyTesting.Unique("account@example.test"), "")
	if err != nil {
		t.Fatalf("insert account: %v", err)
	}
	store, err := New(db)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	now := time.Now().Truncate(time.Second)
	token := oauth.HashSecret(rand.Text())
	grantId, err := store.InsertGrant(ctx, &oauth.Grant{
		AccountId: account.Id, ClientId: "a-client", Resource: "https://resource.example/mcp", Scope: "vocab", CreatedAt: now,
	}, token, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("insert grant: %v", err)
	}

	// Another transaction holds the grant's row, as one presenting the same token at once would.
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer func() { _ = holder.Rollback() }()
	var holderPid int
	if err := holder.QueryRowContext(ctx, `SELECT pg_backend_pid();`).Scan(&holderPid); err != nil {
		t.Fatalf("holder pid: %v", err)
	}
	if _, err := holder.ExecContext(ctx, `SELECT 1 FROM oauth_grant WHERE id = $1 FOR UPDATE;`, grantId); err != nil {
		t.Fatalf("hold grant: %v", err)
	}

	rotated := make(chan error, 1)
	go func() {
		_, err := store.RotateRefreshToken(ctx, token, oauth.HashSecret(rand.Text()), now.Add(time.Hour), now, nil)
		rotated <- err
	}()

	// The account is locked only once the rotation waits for the holder.
	for blocked := 0; blocked == 0; {
		if err := db.QueryRowContext(
			ctx,
			`SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid));`,
			holderPid,
		).Scan(&blocked); err != nil {
			t.Fatalf("count blocked: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := db.ExecContext(ctx, `UPDATE account SET locked = true WHERE id = $1;`, account.Id); err != nil {
		t.Fatalf("lock account: %v", err)
	}
	if err := holder.Rollback(); err != nil {
		t.Fatalf("rollback holder: %v", err)
	}

	if err := <-rotated; !errors.Is(err, oauth.ErrAccountInactive) {
		t.Errorf("rotate: %v, want ErrAccountInactive", err)
	}
}

// The store against Postgres, where TEST_DATABASE_URL names a server, through what the endpoints
// rely on.
//
//nolint:tparallel // The contract's group is serial so that it has run when StoreContract returns; its cases are parallel.
func TestStore_Contract(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)
	active, err := apiKeyTesting.InsertAccount(t.Context(), db, apiKeyTesting.Unique("account@example.test"), "")
	if err != nil {
		t.Fatalf("insert account: %v", err)
	}
	locked, err := apiKeyTesting.InsertAccount(t.Context(), db, apiKeyTesting.Unique("account@example.test"), "")
	if err != nil {
		t.Fatalf("insert account: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE account SET locked = true WHERE id = $1;`, locked.Id); err != nil {
		t.Fatalf("lock account: %v", err)
	}

	store, err := New(db)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	oauthTesting.StoreContract(t, store, active.Id, locked.Id)
}

// A store that keeps identities keeps requests for resources as any store does, and identity
// requests besides.
//
//nolint:tparallel // As above.
func TestStore_ContractWithIdentity(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)
	active, err := apiKeyTesting.InsertAccount(t.Context(), db, apiKeyTesting.Unique("account@example.test"), "")
	if err != nil {
		t.Fatalf("insert account: %v", err)
	}
	locked, err := apiKeyTesting.InsertAccount(t.Context(), db, apiKeyTesting.Unique("account@example.test"), "")
	if err != nil {
		t.Fatalf("insert account: %v", err)
	}
	if _, err := db.ExecContext(t.Context(), `UPDATE account SET locked = true WHERE id = $1;`, locked.Id); err != nil {
		t.Fatalf("lock account: %v", err)
	}

	store, err := New(db, postgres_store_config.WithIdentity(true))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	oauthTesting.StoreContract(t, store, active.Id, locked.Id)
	oauthTesting.IdentityContract(t, store, active.Id)
}

// A store not made to keep identities refuses one rather than drop it, and reads no sign-in.
func TestStore_IdentityNotKept(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)
	account, err := apiKeyTesting.InsertAccount(t.Context(), db, apiKeyTesting.Unique("account@example.test"), "")
	if err != nil {
		t.Fatalf("insert account: %v", err)
	}
	store, err := New(db)
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	identity := &oauth.Identity{MethodReferences: []string{"ext"}, AuthenticatedAt: time.Now()}

	testCases := []struct {
		name string
		call func() error
	}{
		{
			name: "an identity request",
			call: func() error {
				_, err := store.InsertAuthorizationRequest(t.Context(), &oauth.AuthorizationRequest{
					AccountId: account.Id, ClientId: "a-client", Scope: "openid", ExpiresAt: time.Now().Add(time.Minute), Identity: identity,
				})
				return err
			},
		},
		{
			name: "an identity request's code",
			call: func() error {
				return store.InsertAuthorizationCode(t.Context(), oauth.HashSecret(rand.Text()), &oauth.AuthorizationCode{
					AccountId: account.Id, ClientId: "a-client", Scope: "openid", ExpiresAt: time.Now().Add(time.Minute), Identity: identity,
				})
			},
		},
		{
			name: "a sign-in",
			call: func() error {
				_, err := store.ActiveAuthentication(t.Context(), account.Id, "00000000-0000-0000-0000-000000000000")
				return err
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if err := testCase.call(); !errors.Is(err, oauth.ErrIdentityNotKept) {
				t.Errorf("%s: %v, want ErrIdentityNotKept", testCase.name, err)
			}
		})
	}
}

// An identity with no time of sign-in could not be told from none once kept, and is refused.
func TestStore_IdentityWithoutTime(t *testing.T) {
	t.Parallel()

	store, err := New(apiKeyTesting.Db(t), postgres_store_config.WithIdentity(true))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	_, err = store.InsertAuthorizationRequest(t.Context(), &oauth.AuthorizationRequest{
		AccountId: "00000000-0000-0000-0000-000000000000", Identity: &oauth.Identity{Nonce: "a-nonce"},
	})
	if emptyError, ok := errors.AsType[*empty_error.Error](err); !ok || emptyError.Field != "identity authenticated at" {
		t.Errorf("got %v, want empty identity authenticated at", err)
	}
	err = store.InsertAuthorizationCode(t.Context(), oauth.HashSecret(rand.Text()), &oauth.AuthorizationCode{
		AccountId: "00000000-0000-0000-0000-000000000000", Identity: &oauth.Identity{Nonce: "a-nonce"},
	})
	if emptyError, ok := errors.AsType[*empty_error.Error](err); !ok || emptyError.Field != "identity authenticated at" {
		t.Errorf("code: got %v, want empty identity authenticated at", err)
	}
}

func TestStore_ActiveAuthentication(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)
	store, err := New(db, postgres_store_config.WithIdentity(true))
	if err != nil {
		t.Fatalf("new: %v", err)
	}

	type signIn struct {
		accountId        string
		authenticationId string
		emailAddress     string
		createdAt        time.Time
	}
	newSignIn := func(t *testing.T, details *authenticationPkg.Details, duration time.Duration) *signIn {
		t.Helper()

		emailAddress := apiKeyTesting.Unique("member@example.test")
		account, err := apiKeyTesting.InsertAccount(t.Context(), db, emailAddress, "")
		if err != nil {
			t.Fatalf("insert account: %v", err)
		}
		var authentication *authenticationPkg.Authentication
		if details == nil {
			authentication, err = database.InsertAuthentication(t.Context(), account.Id, nil, duration, nil, db)
		} else {
			if details.EmailAddress == "" {
				details.EmailAddress = emailAddress
			}
			authentication, err = database.InsertAuthenticationWithDetails(t.Context(), account.Id, nil, duration, nil, details, db)
		}
		if err != nil || authentication == nil {
			t.Fatalf("insert authentication: %v", err)
		}
		var createdAt time.Time
		if err := db.QueryRowContext(t.Context(), `SELECT created_at FROM authentication WHERE id = $1;`, authentication.Id).Scan(&createdAt); err != nil {
			t.Fatalf("select created at: %v", err)
		}
		return &signIn{accountId: account.Id, authenticationId: authentication.Id, emailAddress: emailAddress, createdAt: createdAt}
	}
	exec := func(t *testing.T, query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	withDetails := func() *authenticationPkg.Details {
		return &authenticationPkg.Details{MethodReferences: []string{"ext", "mfa"}}
	}

	testCases := []struct {
		name    string
		details *authenticationPkg.Details
		// expired makes the sign-in's authentication expire as soon as it is made.
		expired bool
		// change is done to the sign-in before it is read, and ask names what is read.
		change   func(t *testing.T, s *signIn)
		ask      func(s *signIn) (string, string)
		notFound bool
		// wantAccountAddress is the account's address read where it differs from the sign-in's.
		wantAccountAddress string
	}{
		{name: "an active sign-in with its details", details: withDetails()},
		{name: "an active sign-in recorded without them"},
		{
			name:    "the account's address changed since",
			details: withDetails(),
			change: func(t *testing.T, s *signIn) {
				exec(t, `UPDATE account SET email_address = $1 WHERE id = $2;`, "renamed-"+s.emailAddress, s.accountId)
			},
			wantAccountAddress: "renamed-",
		},
		{
			name:    "an ended sign-in",
			details: withDetails(),
			change: func(t *testing.T, s *signIn) {
				exec(t, `UPDATE authentication SET ended = true WHERE id = $1;`, s.authenticationId)
			},
			notFound: true,
		},
		{name: "an expired sign-in", details: withDetails(), expired: true, notFound: true},
		{
			name:     "a sign-in of a locked account",
			details:  withDetails(),
			change:   func(t *testing.T, s *signIn) { exec(t, `UPDATE account SET locked = true WHERE id = $1;`, s.accountId) },
			notFound: true,
		},
		{
			name:     "another account's sign-in",
			details:  withDetails(),
			ask:      func(s *signIn) (string, string) { return "00000000-0000-0000-0000-000000000000", s.authenticationId },
			notFound: true,
		},
		{
			name:     "an id the table cannot hold",
			details:  withDetails(),
			ask:      func(s *signIn) (string, string) { return s.accountId, "not-a-uuid" },
			notFound: true,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			duration := time.Hour
			if testCase.expired {
				duration = -time.Second
			}
			made := newSignIn(t, testCase.details, duration)
			if testCase.change != nil {
				testCase.change(t, made)
			}
			accountId, authenticationId := made.accountId, made.authenticationId
			if testCase.ask != nil {
				accountId, authenticationId = testCase.ask(made)
			}

			got, err := store.ActiveAuthentication(t.Context(), accountId, authenticationId)
			if testCase.notFound {
				if !errors.Is(err, oauth.ErrNotFound) {
					t.Errorf("%s: %+v, %v, want ErrNotFound", testCase.name, got, err)
				}
				return
			}
			if err != nil || got == nil {
				t.Fatalf("%s: %v", testCase.name, err)
			}

			want := &oauth.Authentication{AccountEmailAddress: testCase.wantAccountAddress + made.emailAddress, AuthenticatedAt: made.createdAt}
			if testCase.details != nil {
				want.EmailAddress, want.MethodReferences = made.emailAddress, testCase.details.MethodReferences
			}
			if got.EmailAddress != want.EmailAddress || got.AccountEmailAddress != want.AccountEmailAddress ||
				!reflect.DeepEqual(got.MethodReferences, want.MethodReferences) || !got.AuthenticatedAt.Equal(want.AuthenticatedAt) {
				t.Errorf("%s: %+v, want %+v", testCase.name, got, want)
			}
		})
	}
}

// What the store refuses before it asks the database anything.
func TestStore_Refusals(t *testing.T) {
	t.Parallel()

	if _, err := New(nil); err == nil {
		t.Error("a store without a database")
	}

	store, err := New(altshiftSqlTesting.NewDb())
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	ctx := t.Context()

	testCases := []struct {
		name string
		call func() error
	}{
		{name: "no request", call: func() error { _, err := store.InsertAuthorizationRequest(ctx, nil); return err }},
		{name: "a request of no account", call: func() error {
			_, err := store.InsertAuthorizationRequest(ctx, &oauth.AuthorizationRequest{})
			return err
		}},
		{name: "no request id", call: func() error { _, err := store.PopAuthorizationRequest(ctx, ""); return err }},
		{name: "no code hash", call: func() error { return store.InsertAuthorizationCode(ctx, nil, &oauth.AuthorizationCode{}) }},
		{name: "no code", call: func() error { return store.InsertAuthorizationCode(ctx, []byte("h"), nil) }},
		{name: "no code hash to pop", call: func() error { _, err := store.PopAuthorizationCode(ctx, nil); return err }},
		{name: "no grant", call: func() error { _, err := store.InsertGrant(ctx, nil, []byte("h"), time.Now()); return err }},
		{name: "no refresh token hash", call: func() error { _, err := store.InsertGrant(ctx, &oauth.Grant{}, nil, time.Now()); return err }},
		{name: "no refresh token to rotate", call: func() error {
			_, err := store.RotateRefreshToken(ctx, nil, []byte("n"), time.Now(), time.Now(), nil)
			return err
		}},
		{name: "no refresh token to revoke", call: func() error { return store.RevokeRefreshToken(ctx, nil) }},
		{name: "no account", call: func() error { _, err := store.AccountActive(ctx, ""); return err }},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if err := testCase.call(); err == nil {
				t.Errorf("%s: no error", testCase.name)
			}
		})
	}
}

func TestIsUuid(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		id   string
		want bool
	}{
		{name: "as Postgres writes one", id: "0b0e7c4c-8f0b-4c5e-9d3a-2f6a1c9e7b10", want: true},
		{name: "in capitals", id: "0B0E7C4C-8F0B-4C5E-9D3A-2F6A1C9E7B10", want: true},
		{name: "not one at all", id: "never-made"},
		{name: "without hyphens", id: "0b0e7c4c8f0b4c5e9d3a2f6a1c9e7b10"},
		{name: "a hyphen out of place", id: "0b0e7c4c8-f0b-4c5e-9d3a-2f6a1c9e7b10"},
		{name: "a letter beyond f", id: "0b0e7c4c-8f0b-4c5e-9d3a-2f6a1c9e7b1g"},
		{name: "in braces", id: "{0b0e7c4c-8f0b-4c5e-9d3a-2f6a1c9e7b}"},
		{name: "empty", id: ""},
	}
	for _, testCase := range testCases {
		if got := isUuid(testCase.id); got != testCase.want {
			t.Errorf("%s: got %t, want %t", testCase.name, got, testCase.want)
		}
	}
}
