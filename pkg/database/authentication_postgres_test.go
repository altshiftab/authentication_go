package database_test

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	apiKeyTesting "github.com/altshiftab/authentication_go/pkg/api_key/testing"
	"github.com/altshiftab/authentication_go/pkg/database"
	databaseErrors "github.com/altshiftab/authentication_go/pkg/database/errors"
	authenticationPkg "github.com/altshiftab/authentication_go/pkg/database/types/authentication"
	"github.com/altshiftab/utils_go/pkg/database/sql/postgres"
)

// The tests here are of the queries themselves, so they run against Postgres, where TEST_DATABASE_URL
// names a server, and are skipped where it does not.
func TestMain(m *testing.M) {
	os.Exit(apiKeyTesting.Main(m, "database"))
}

// newAuthentication is a running sign-in of an account of its own, by its id.
func newAuthentication(t *testing.T, db *sql.DB) string {
	t.Helper()

	account, err := apiKeyTesting.InsertAccount(t.Context(), db, strings.ToLower(rand.Text())+"@example.test")
	if err != nil {
		t.Fatalf("insert account: %v", err)
	}

	session, err := account.ActiveSession(t.Context(), db)
	if err != nil {
		t.Fatalf("active session: %v", err)
	}

	return session.AuthenticationId
}

// selectDbscPublicKey is the key registered for the authentication, nil where there is none.
func selectDbscPublicKey(t *testing.T, db *sql.DB, authenticationId string) []byte {
	t.Helper()

	var key []byte
	if err := db.QueryRowContext(
		t.Context(),
		`SELECT dbsc_public_key FROM authentication WHERE id = $1;`,
		authenticationId,
	).Scan(&key); err != nil {
		t.Fatalf("select dbsc public key: %v", err)
	}

	return key
}

// A session's device key is registered once. Whoever holds a copy of the cookie can ask to register
// one, so a second key, or the same one again, is refused and the first stays.
func TestUpdateAuthenticationWithDbscPublicKey_RegistersOnce(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)

	firstKey := []byte("first key")
	secondKey := []byte("second key")

	testCases := []struct {
		name          string
		registeredKey []byte
		key           []byte
		noSuchSession bool
		wantErr       error
		wantKey       []byte
	}{
		{name: "the first key is registered", key: firstKey, wantKey: firstKey},
		{
			name:          "another key does not replace it",
			registeredKey: firstKey,
			key:           secondKey,
			wantErr:       databaseErrors.ErrDbscPublicKeyRegistered,
			wantKey:       firstKey,
		},
		{
			name:          "nor does the same key again",
			registeredKey: firstKey,
			key:           firstKey,
			wantErr:       databaseErrors.ErrDbscPublicKeyRegistered,
			wantKey:       firstKey,
		},
		{name: "an authentication that is not there", key: firstKey, noSuchSession: true, wantErr: sql.ErrNoRows},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			authenticationId := newAuthentication(t, db)
			if testCase.noSuchSession {
				authenticationId = apiKeyTesting.UnrecordedAuthenticationId
			}

			if testCase.registeredKey != nil {
				if err := database.UpdateAuthenticationWithDbscPublicKey(t.Context(), authenticationId, testCase.registeredKey, db); err != nil {
					t.Fatalf("%s: registering the first key: %v", testCase.name, err)
				}
			}

			err := database.UpdateAuthenticationWithDbscPublicKey(t.Context(), authenticationId, testCase.key, db)
			if testCase.wantErr == nil && err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}
			if testCase.wantErr != nil && !errors.Is(err, testCase.wantErr) {
				t.Fatalf("%s: error %v, want %v", testCase.name, err, testCase.wantErr)
			}

			if testCase.noSuchSession {
				return
			}
			if key := selectDbscPublicKey(t, db, authenticationId); !bytes.Equal(key, testCase.wantKey) {
				t.Errorf("%s: registered key %q, want %q", testCase.name, key, testCase.wantKey)
			}
		})
	}
}

// What a refresh records is what the next one reads: the expiry a device bound session's idle bound
// is measured from, absent until the first refresh.
func TestSelectRefreshAuthentication_SessionExpiresAt(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)

	testCases := []struct {
		name     string
		recorded *time.Time
	}{
		{name: "never refreshed"},
		{name: "refreshed", recorded: new(time.Now().Add(15 * time.Minute).Truncate(time.Microsecond))},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			authenticationId := newAuthentication(t, db)

			if testCase.recorded != nil {
				if err := database.UpdateAuthenticationWithSessionExpiresAt(t.Context(), authenticationId, *testCase.recorded, db); err != nil {
					t.Fatalf("%s: update authentication with session expires at: %v", testCase.name, err)
				}
			}

			authentication, err := database.SelectRefreshAuthentication(t.Context(), authenticationId, db)
			if err != nil {
				t.Fatalf("%s: select refresh authentication: %v", testCase.name, err)
			}

			got := authentication.SessionExpiresAt
			switch {
			case testCase.recorded == nil && got != nil:
				t.Errorf("%s: session expires at %s, want none", testCase.name, got)
			case testCase.recorded != nil && (got == nil || !got.Equal(*testCase.recorded)):
				t.Errorf("%s: session expires at %v, want %s", testCase.name, got, testCase.recorded)
			}
		})
	}

	t.Run("an authentication that is not there", func(t *testing.T) {
		t.Parallel()

		err := database.UpdateAuthenticationWithSessionExpiresAt(t.Context(), apiKeyTesting.UnrecordedAuthenticationId, time.Now(), db)
		if !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("error %v, want %v", err, sql.ErrNoRows)
		}
	})
}

// Every flow begun removes the flows that expired more than a while ago, which nothing else would: a
// flow is begun by anyone who asks, and is otherwise removed only by the callback that completes it.
// One that expired within the last 30 days is kept, for a callback arriving late to restart its
// sign-in from, and for the database dumps to hold.
func TestInsertOauthFlow_PurgesExpiredFlows(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)

	testCases := []struct {
		name      string
		expiresIn time.Duration
		wantKept  bool
	}{
		{name: "a live flow is kept", expiresIn: 5 * time.Minute, wantKept: true},
		{name: "a flow expired a moment ago is kept", expiresIn: -10 * time.Minute, wantKept: true},
		{name: "a flow expired days ago is kept", expiresIn: -72 * time.Hour, wantKept: true},
		{name: "a flow expired a month ago is removed", expiresIn: -31 * 24 * time.Hour},
		{name: "a flow expired months ago is removed", expiresIn: -90 * 24 * time.Hour},
	}

	states := make([]string, len(testCases))
	for index, testCase := range testCases {
		states[index] = rand.Text()
		if _, err := db.ExecContext(
			t.Context(),
			`INSERT INTO oauth_flow (state, code_verifier, redirect_url, expires_at) VALUES ($1, $2, $3, $4);`,
			states[index], rand.Text(), "https://example.test/", time.Now().Add(testCase.expiresIn),
		); err != nil {
			t.Fatalf("%s: insert oauth flow: %v", testCase.name, err)
		}
	}

	flow, err := database.InsertOauthFlow(t.Context(), rand.Text(), rand.Text(), "https://example.test/", 8*time.Minute, db)
	if err != nil {
		t.Fatalf("insert oauth flow: %v", err)
	}
	if flow == nil || flow.Id == "" {
		t.Fatalf("insert oauth flow: no flow made: %+v", flow)
	}

	for index, testCase := range testCases {
		var kept bool
		if err := db.QueryRowContext(
			t.Context(),
			`SELECT EXISTS (SELECT 1 FROM oauth_flow WHERE state = $1);`,
			states[index],
		).Scan(&kept); err != nil {
			t.Fatalf("%s: select oauth flow: %v", testCase.name, err)
		}
		if kept != testCase.wantKept {
			t.Errorf("%s: kept %t, want %t", testCase.name, kept, testCase.wantKept)
		}
	}
}

// Every challenge issued removes the challenges that have expired, which no proof can redeem and
// which nothing else would remove: a challenge is otherwise removed only by the proof redeeming it.
func TestInsertDbscChallenge_PurgesExpiredChallenges(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)
	authenticationId := newAuthentication(t, db)

	testCases := []struct {
		name      string
		expiresIn time.Duration
		wantKept  bool
	}{
		{name: "a live challenge is kept", expiresIn: 5 * time.Minute, wantKept: true},
		{name: "a challenge expired a moment ago is removed", expiresIn: -time.Second},
		{name: "a challenge expired days ago is removed", expiresIn: -72 * time.Hour},
	}

	challenges := make([]string, len(testCases))
	for index, testCase := range testCases {
		challenges[index] = rand.Text()
		if _, err := db.ExecContext(
			t.Context(),
			`INSERT INTO dbsc_challenge (challenge, authentication, expires_at) VALUES ($1, $2, $3);`,
			[]byte(challenges[index]), authenticationId, time.Now().Add(testCase.expiresIn),
		); err != nil {
			t.Fatalf("%s: insert dbsc challenge: %v", testCase.name, err)
		}
	}

	if err := database.InsertDbscChallenge(t.Context(), rand.Text(), authenticationId, time.Hour, db); err != nil {
		t.Fatalf("insert dbsc challenge: %v", err)
	}

	for index, testCase := range testCases {
		var kept bool
		if err := db.QueryRowContext(
			t.Context(),
			`SELECT EXISTS (SELECT 1 FROM dbsc_challenge WHERE challenge = $1);`,
			[]byte(challenges[index]),
		).Scan(&kept); err != nil {
			t.Fatalf("%s: select dbsc challenge: %v", testCase.name, err)
		}
		if kept != testCase.wantKept {
			t.Errorf("%s: kept %t, want %t", testCase.name, kept, testCase.wantKept)
		}
	}
}

// What the store deletes by is indexed, so that neither a removal nor a purge reads the table whole.
func TestSchema_IndexesWhatIsDeletedBy(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)

	testCases := []struct {
		name   string
		table  string
		column string
	}{
		{name: "an expired flow is removed by its state", table: "oauth_flow", column: "state"},
		{name: "expired flows are purged by their expiry", table: "oauth_flow", column: "expires_at"},
		{name: "a challenge is redeemed by its value", table: "dbsc_challenge", column: "challenge"},
		{name: "expired challenges are purged by their expiry", table: "dbsc_challenge", column: "expires_at"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var indexed bool
			if err := db.QueryRowContext(
				t.Context(),
				`SELECT EXISTS (
					SELECT 1 FROM pg_index i
					JOIN pg_class c ON c.oid = i.indrelid
					JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = i.indkey[0]
					WHERE c.relname = $1 AND a.attname = $2
				);`,
				testCase.table, testCase.column,
			).Scan(&indexed); err != nil {
				t.Fatalf("%s: select index: %v", testCase.name, err)
			}
			if !indexed {
				t.Errorf("%s: no index leads with %s.%s", testCase.name, testCase.table, testCase.column)
			}
		})
	}
}

// selectDetails is what the authentication's row records of the sign-in: the address and methods,
// and whether each is NULL.
func selectDetails(t *testing.T, db *sql.DB, authenticationId string) (sql.NullString, []string, bool) {
	t.Helper()

	var emailAddress sql.NullString
	var methodReferences []string
	var methodReferencesNull bool
	if err := db.QueryRowContext(
		t.Context(),
		`SELECT email_address, COALESCE(method_references, '{}'::text[]), method_references IS NULL FROM authentication WHERE id = $1;`,
		authenticationId,
	).Scan(&emailAddress, postgres.TextArrayScanner{Target: &methodReferences}, &methodReferencesNull); err != nil {
		t.Fatalf("select details: %v", err)
	}

	return emailAddress, methodReferences, methodReferencesNull
}

// The details of a sign-in are written with its authentication, in the one row, or not at all: an
// authentication inserted without them names neither column, and one refused -- its token used once
// already -- leaves no row behind to have them added to.
func TestInsertAuthenticationWithDetails(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)

	testCases := []struct {
		name    string
		details *authenticationPkg.Details
	}{
		{name: "with the details", details: &authenticationPkg.Details{EmailAddress: "a@example.test", MethodReferences: []string{"ext", "pwd", "mfa"}}},
		{name: "the service's method alone", details: &authenticationPkg.Details{EmailAddress: "a@example.test", MethodReferences: []string{"otp"}}},
		{name: "without them"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			account, err := apiKeyTesting.InsertAccount(t.Context(), db, strings.ToLower(rand.Text())+"@example.test")
			if err != nil {
				t.Fatalf("%s: insert account: %v", testCase.name, err)
			}

			// The details are of a sign-in at the account's own address, which the insert requires.
			if testCase.details != nil {
				details := *testCase.details
				details.EmailAddress = account.EmailAddress
				testCase.details = &details
			}

			idTokenHash := []byte(rand.Text())
			var authentication *authenticationPkg.Authentication
			if testCase.details != nil {
				authentication, err = database.InsertAuthenticationWithDetails(t.Context(), account.Id, idTokenHash, time.Hour, nil, testCase.details, db)
			} else {
				authentication, err = database.InsertAuthentication(t.Context(), account.Id, idTokenHash, time.Hour, nil, db)
			}
			if err != nil || authentication == nil {
				t.Fatalf("%s: insert: %+v, %v", testCase.name, authentication, err)
			}

			emailAddress, methodReferences, methodReferencesNull := selectDetails(t, db, authentication.Id)
			if testCase.details == nil {
				if emailAddress.Valid || !methodReferencesNull || authentication.EmailAddress != "" || authentication.MethodReferences != nil {
					t.Errorf("%s: recorded %v and %q, returned %+v, want none", testCase.name, emailAddress, methodReferences, authentication)
				}
				return
			}
			if emailAddress.String != testCase.details.EmailAddress || !slices.Equal(methodReferences, testCase.details.MethodReferences) {
				t.Errorf("%s: recorded %v and %q, want %+v", testCase.name, emailAddress, methodReferences, testCase.details)
			}
			if authentication.EmailAddress != testCase.details.EmailAddress || !slices.Equal(authentication.MethodReferences, testCase.details.MethodReferences) {
				t.Errorf("%s: returned %+v, want %+v", testCase.name, authentication, testCase.details)
			}

			// The token again: refused, and nothing written.
			before := countAuthentications(t, db, account.Id)
			_, err = database.InsertAuthenticationWithDetails(t.Context(), account.Id, idTokenHash, time.Hour, nil, testCase.details, db)
			if !errors.Is(err, databaseErrors.ErrIdTokenAlreadyUsed) {
				t.Errorf("%s: the token again: %v, want %v", testCase.name, err, databaseErrors.ErrIdTokenAlreadyUsed)
			}
			if after := countAuthentications(t, db, account.Id); after != before {
				t.Errorf("%s: the token again left %d authentications, want %d", testCase.name, after, before)
			}
		})
	}
}

// countAuthentications is how many authentications the account has.
func countAuthentications(t *testing.T, db *sql.DB, accountId string) int {
	t.Helper()

	var count int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM authentication WHERE account = $1;`, accountId).Scan(&count); err != nil {
		t.Fatalf("count authentications: %v", err)
	}

	return count
}

// insertAuthenticationFor inserts a sign-in of the account, with the details of a sign-in at
// emailAddress where withDetails says so.
func insertAuthenticationFor(t *testing.T, db *sql.DB, accountId string, emailAddress string, withDetails bool) (*authenticationPkg.Authentication, error) {
	t.Helper()

	if !withDetails {
		return database.InsertAuthentication(t.Context(), accountId, []byte(rand.Text()), time.Hour, nil, db)
	}

	return database.InsertAuthenticationWithDetails(
		t.Context(),
		accountId,
		[]byte(rand.Text()),
		time.Hour,
		nil,
		&authenticationPkg.Details{EmailAddress: emailAddress, MethodReferences: []string{"otp"}},
		db,
	)
}

// A sign-in is not recorded for an account that is locked, gone, or -- where the details are
// recorded -- no longer at the address signed in with, whatever the sign-in read of it earlier.
func TestInsertAuthentication_RefusedForChangedAccount(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)

	testCases := []struct {
		name         string
		withDetails  bool
		change       string
		otherAddress bool
		removed      bool
		wantErr      error
	}{
		{name: "an unlocked account", wantErr: nil},
		{name: "an unlocked account, with details", withDetails: true, wantErr: nil},
		{name: "a locked account", change: `UPDATE account SET locked = true WHERE id = $1;`, wantErr: databaseErrors.ErrAccountChanged},
		{name: "a locked account, with details", withDetails: true, change: `UPDATE account SET locked = true WHERE id = $1;`, wantErr: databaseErrors.ErrAccountChanged},
		{name: "another address, with details", withDetails: true, otherAddress: true, wantErr: databaseErrors.ErrAccountChanged},
		{name: "a removed account", removed: true, wantErr: databaseErrors.ErrAccountChanged},
		{name: "a removed account, with details", withDetails: true, removed: true, wantErr: databaseErrors.ErrAccountChanged},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			account, err := apiKeyTesting.InsertAccount(t.Context(), db, strings.ToLower(rand.Text())+"@example.test")
			if err != nil {
				t.Fatalf("%s: insert account: %v", testCase.name, err)
			}
			if testCase.change != "" {
				if _, err := db.ExecContext(t.Context(), testCase.change, account.Id); err != nil {
					t.Fatalf("%s: change: %v", testCase.name, err)
				}
			}
			if testCase.removed {
				if _, err := db.ExecContext(t.Context(), `DELETE FROM account WHERE id = $1;`, account.Id); err != nil {
					t.Fatalf("%s: remove: %v", testCase.name, err)
				}
			}

			emailAddress := account.EmailAddress
			if testCase.otherAddress {
				emailAddress = strings.ToLower(rand.Text()) + "@example.test"
			}

			authentication, err := insertAuthenticationFor(t, db, account.Id, emailAddress, testCase.withDetails)
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("%s: got %v, want %v", testCase.name, err, testCase.wantErr)
			}

			wantCount := 0
			if testCase.wantErr == nil {
				wantCount = 1
				if authentication == nil || authentication.Id == "" {
					t.Fatalf("%s: got %+v, want an authentication", testCase.name, authentication)
				}
			}
			if count := countAuthentications(t, db, account.Id); count != wantCount {
				t.Errorf("%s: %d authentications, want %d", testCase.name, count, wantCount)
			}
		})
	}
}

// A sign-in that inserts while a change to its account is under way waits for the change, and is
// recorded only if the account it then finds is one it may sign in to. What is tested is the race the
// lock closes: a sign-in that read the account before a lock and inserts after the lock has ended
// the account's authentications, which the lock would never see.
func TestInsertAuthentication_WaitsForChangeUnderWay(t *testing.T) {
	t.Parallel()

	db := apiKeyTesting.Db(t)

	testCases := []struct {
		name        string
		withDetails bool
		change      string
		commit      bool
		wantErr     error
	}{
		{name: "a lock committed", change: `UPDATE account SET locked = true WHERE id = $1;`, commit: true, wantErr: databaseErrors.ErrAccountChanged},
		{name: "a lock committed, with details", withDetails: true, change: `UPDATE account SET locked = true WHERE id = $1;`, commit: true, wantErr: databaseErrors.ErrAccountChanged},
		{name: "a lock rolled back", change: `UPDATE account SET locked = true WHERE id = $1;`, wantErr: nil},
		{name: "an address change committed, with details", withDetails: true, change: `UPDATE account SET email_address = 'changed.' || email_address WHERE id = $1;`, commit: true, wantErr: databaseErrors.ErrAccountChanged},
		{name: "a name change committed", change: `UPDATE account SET name = 'Example' WHERE id = $1;`, commit: true, wantErr: nil},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			account, err := apiKeyTesting.InsertAccount(t.Context(), db, strings.ToLower(rand.Text())+"@example.test")
			if err != nil {
				t.Fatalf("%s: insert account: %v", testCase.name, err)
			}

			// The change, as the account cruders make one: the account row is locked first, and the
			// account's authentications ended after, in the same transaction.
			transaction, err := db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatalf("%s: begin: %v", testCase.name, err)
			}
			defer func() { _ = transaction.Rollback() }()

			var changerPid int
			if err := transaction.QueryRowContext(t.Context(), `SELECT pg_backend_pid();`).Scan(&changerPid); err != nil {
				t.Fatalf("%s: backend pid: %v", testCase.name, err)
			}
			if _, err := transaction.ExecContext(t.Context(), testCase.change, account.Id); err != nil {
				t.Fatalf("%s: change: %v", testCase.name, err)
			}

			var waitGroup sync.WaitGroup
			var insertErr error
			waitGroup.Go(func() {
				_, insertErr = insertAuthenticationFor(t, db, account.Id, account.EmailAddress, testCase.withDetails)
			})

			// The sign-in is to be waiting on the change before the change ends anything: otherwise
			// the order tested is not the one the race needs.
			deadline := time.Now().Add(10 * time.Second)
			for {
				var waiting bool
				if err := db.QueryRowContext(
					t.Context(),
					`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)) AND query LIKE 'INSERT INTO authentication%');`,
					changerPid,
				).Scan(&waiting); err != nil {
					t.Fatalf("%s: select waiting: %v", testCase.name, err)
				}
				if waiting {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s: the sign-in never waited on the change", testCase.name)
				}
				time.Sleep(10 * time.Millisecond)
			}

			if _, err := transaction.ExecContext(
				t.Context(),
				`UPDATE authentication SET ended = true, ended_at = now() WHERE account = $1 AND NOT ended;`,
				account.Id,
			); err != nil {
				t.Fatalf("%s: end authentications: %v", testCase.name, err)
			}
			if testCase.commit {
				err = transaction.Commit()
			} else {
				err = transaction.Rollback()
			}
			if err != nil {
				t.Fatalf("%s: end transaction: %v", testCase.name, err)
			}

			waitGroup.Wait()
			if !errors.Is(insertErr, testCase.wantErr) {
				t.Fatalf("%s: got %v, want %v", testCase.name, insertErr, testCase.wantErr)
			}

			var running int
			if err := db.QueryRowContext(
				t.Context(),
				`SELECT count(*) FROM authentication au JOIN account a ON a.id = au.account WHERE au.account = $1 AND NOT au.ended AND a.locked;`,
				account.Id,
			).Scan(&running); err != nil {
				t.Fatalf("%s: count running: %v", testCase.name, err)
			}
			if running != 0 {
				t.Errorf("%s: %d authentications running for a locked account", testCase.name, running)
			}
		})
	}
}
