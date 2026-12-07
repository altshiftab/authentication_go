// Package postgres_store keeps what the OAuth authorization server hands out in the tables of
// database/types/oauth_authorization, alongside the service's accounts.
//
// Made with postgres_store_config.WithIdentity, it keeps identity requests and their codes too, and
// is the identity store the authorize endpoint reads a session's sign-in from. Without it, it reads
// and writes only the columns it did before identities were kept, so that a schema without theirs
// keeps working. Made with postgres_store_config.WithAccountless, it keeps the codes of identity
// requests answered for someone without an account, in a table of their own.
package postgres_store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/altshiftab/authentication_go/pkg/oauth"
	"github.com/altshiftab/authentication_go/pkg/oauth/types/postgres_store/postgres_store_config"
	"github.com/altshiftab/utils_go/pkg/database/sql/postgres"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/empty_error"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
)

const (
	deleteExpiredRequestsQuery = `DELETE FROM oauth_authorization_request WHERE expires_at < now();`
	insertRequestQuery         = `INSERT INTO oauth_authorization_request (account, client_id, client_name, redirect_uri, state, code_challenge, resource, scope, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id;`
	popRequestQuery            = `DELETE FROM oauth_authorization_request WHERE id = $1 RETURNING account, client_id, client_name, redirect_uri, state, code_challenge, resource, scope, expires_at;`

	deleteExpiredCodesQuery = `DELETE FROM oauth_authorization_code WHERE expires_at < now();`
	insertCodeQuery         = `INSERT INTO oauth_authorization_code (code_hash, account, client_id, redirect_uri, code_challenge, resource, scope, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8);`
	popCodeQuery            = `DELETE FROM oauth_authorization_code WHERE code_hash = $1 RETURNING account, client_id, redirect_uri, code_challenge, resource, scope, expires_at;`

	// The queries of a store that keeps identities, with the four columns of an identity request.
	insertRequestWithIdentityQuery = `INSERT INTO oauth_authorization_request (account, client_id, client_name, redirect_uri, state, code_challenge, resource, scope, expires_at, nonce, email_address, method_references, authenticated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULLIF($10, ''), NULLIF($11, ''), $12, $13) RETURNING id;`
	popRequestWithIdentityQuery    = `DELETE FROM oauth_authorization_request WHERE id = $1 RETURNING account, client_id, client_name, redirect_uri, state, code_challenge, resource, scope, expires_at, COALESCE(nonce, ''), COALESCE(email_address, ''), method_references, authenticated_at;`
	insertCodeWithIdentityQuery    = `INSERT INTO oauth_authorization_code (code_hash, account, client_id, redirect_uri, code_challenge, resource, scope, expires_at, nonce, email_address, method_references, authenticated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, ''), NULLIF($10, ''), $11, $12);`
	popCodeWithIdentityQuery       = `DELETE FROM oauth_authorization_code WHERE code_hash = $1 RETURNING account, client_id, redirect_uri, code_challenge, resource, scope, expires_at, COALESCE(nonce, ''), COALESCE(email_address, ''), method_references, authenticated_at;`

	// The queries of a store that keeps accountless codes, in their own table.
	deleteExpiredAccountlessCodesQuery = `DELETE FROM oauth_accountless_authorization_code WHERE expires_at < now();`
	insertAccountlessCodeQuery         = `INSERT INTO oauth_accountless_authorization_code (code_hash, subject, client_id, redirect_uri, code_challenge, scope, expires_at, nonce, email_address, method_references, authenticated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), NULLIF($9, ''), $10, $11);`
	popAccountlessCodeQuery            = `DELETE FROM oauth_accountless_authorization_code WHERE code_hash = $1 RETURNING subject, client_id, redirect_uri, code_challenge, scope, expires_at, COALESCE(nonce, ''), COALESCE(email_address, ''), method_references, authenticated_at;`

	// selectActiveAuthenticationQuery is a sign-in neither ended nor expired, of an account not
	// locked, with the account's address as it is now.
	selectActiveAuthenticationQuery = `SELECT COALESCE(au.email_address, ''), a.email_address, au.method_references, au.created_at FROM authentication au JOIN account a ON a.id = au.account WHERE au.id = $1 AND au.account = $2 AND NOT au.ended AND au.expires_at > now() AND NOT a.locked;`

	insertGrantQuery        = `INSERT INTO oauth_grant (account, client_id, resource, scope, key_thumbprint, created_at) VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6) RETURNING id;`
	insertRefreshTokenQuery = `INSERT INTO oauth_refresh_token (token_hash, oauth_grant, expires_at) VALUES ($1, $2, $3);`                                                                                                                                                                         //nolint:gosec // G101: a query naming its token column, not a credential.
	selectRefreshTokenQuery = `SELECT rt.used_at, rt.expires_at, g.id, g.account, g.client_id, g.resource, g.scope, COALESCE(g.key_thumbprint, ''), g.created_at, g.revoked FROM oauth_refresh_token rt JOIN oauth_grant g ON g.id = rt.oauth_grant WHERE rt.token_hash = $1 FOR UPDATE OF rt, g;` //nolint:gosec // G101: a query naming its token column, not a credential.
	spendRefreshTokenQuery  = `UPDATE oauth_refresh_token SET used_at = $1 WHERE token_hash = $2;`                                                                                                                                                                                                 //nolint:gosec // G101: a query naming its token column, not a credential.
	revokeGrantQuery        = `UPDATE oauth_grant SET revoked = true WHERE id = $1;`

	revokeGrantOfRefreshTokenQuery = `UPDATE oauth_grant SET revoked = true WHERE id = (SELECT oauth_grant FROM oauth_refresh_token WHERE token_hash = $1);` //nolint:gosec // G101: a query naming its token column, not a credential.

	selectAccountLockedQuery = `SELECT locked FROM account WHERE id = $1;`
)

type Store struct {
	db          *sql.DB
	identity    bool
	accountless bool
}

var (
	_ oauth.Store         = (*Store)(nil)
	_ oauth.IdentityStore = (*Store)(nil)
)

func New(db *sql.DB, options ...postgres_store_config.Option) (*Store, error) {
	if db == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("sql db"))
	}
	config := postgres_store_config.New(options...)
	return &Store{db: db, identity: config.Identity, accountless: config.Accountless}, nil
}

// identityColumns are the values of an identity's four columns, all null for none.
func identityColumns(identity *oauth.Identity) (string, string, []string, sql.NullTime, error) {
	if identity == nil {
		return "", "", nil, sql.NullTime{}, nil
	}
	// A request's identity is told from none by its time, the one column every identity has.
	if identity.AuthenticatedAt.IsZero() {
		return "", "", nil, sql.NullTime{}, altshiftErrors.NewWithTrace(empty_error.New("identity authenticated at"))
	}
	return identity.Nonce, identity.EmailAddress, identity.MethodReferences, sql.NullTime{Time: identity.AuthenticatedAt, Valid: true}, nil
}

// identityScan reads an identity's four columns; Identity is nil where they are null.
type identityScan struct {
	nonce            string
	emailAddress     string
	methodReferences []string
	authenticatedAt  sql.NullTime
}

func (i *identityScan) targets() []any {
	return []any{&i.nonce, &i.emailAddress, postgres.TextArrayScanner{Target: &i.methodReferences}, &i.authenticatedAt}
}

func (i *identityScan) identity() *oauth.Identity {
	if !i.authenticatedAt.Valid {
		return nil
	}
	return &oauth.Identity{
		Nonce:            i.nonce,
		EmailAddress:     i.emailAddress,
		MethodReferences: i.methodReferences,
		AuthenticatedAt:  i.authenticatedAt.Time,
	}
}

// ActiveAuthentication is the account's sign-in by its id, as the authentication table recorded it;
// ErrNotFound where it has ended or expired, the account is locked, or either id is not one the
// table could hold. ErrIdentityNotKept from a store not made to keep identities.
func (s *Store) ActiveAuthentication(ctx context.Context, accountId string, authenticationId string) (*oauth.Authentication, error) {
	if !s.identity {
		return nil, altshiftErrors.NewWithTrace(oauth.ErrIdentityNotKept)
	}
	if accountId == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("account id"))
	}
	if authenticationId == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("authentication id"))
	}
	if !isUuid(accountId) || !isUuid(authenticationId) {
		return nil, oauth.ErrNotFound
	}

	authentication := &oauth.Authentication{}
	err := s.db.QueryRowContext(ctx, selectActiveAuthenticationQuery, authenticationId, accountId).Scan(
		&authentication.EmailAddress, &authentication.AccountEmailAddress,
		postgres.TextArrayScanner{Target: &authentication.MethodReferences}, &authentication.AuthenticatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, oauth.ErrNotFound
	}
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql query row (select active authentication): %w", err), accountId, authenticationId)
	}

	return authentication, nil
}

func (s *Store) InsertAuthorizationRequest(ctx context.Context, request *oauth.AuthorizationRequest) (string, error) {
	if request == nil {
		return "", altshiftErrors.NewWithTrace(nil_error.New("authorization request"))
	}
	if request.AccountId == "" {
		return "", altshiftErrors.NewWithTrace(empty_error.New("account id"))
	}
	if request.Accountless {
		return "", altshiftErrors.NewWithTrace(oauth.ErrAccountlessNotKept)
	}
	if request.Identity != nil && !s.identity {
		return "", altshiftErrors.NewWithTrace(oauth.ErrIdentityNotKept)
	}
	nonce, emailAddress, methodReferences, authenticatedAt, err := identityColumns(request.Identity)
	if err != nil {
		return "", err
	}

	// Requests no one answered are cleared on the way: there is nothing else to clear them.
	if _, err := s.db.ExecContext(ctx, deleteExpiredRequestsQuery); err != nil {
		return "", altshiftErrors.NewWithTrace(fmt.Errorf("sql exec (delete expired requests): %w", err))
	}

	query, args := insertRequestQuery, []any{
		request.AccountId, request.ClientId, request.ClientName, request.RedirectUri, request.State,
		request.CodeChallenge, request.Resource, request.Scope, request.ExpiresAt,
	}
	if s.identity {
		query, args = insertRequestWithIdentityQuery, append(args, nonce, emailAddress, methodReferences, authenticatedAt)
	}

	var id string
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&id); err != nil {
		return "", altshiftErrors.NewWithTrace(fmt.Errorf("sql query row (insert request): %w", err))
	}

	return id, nil
}

func (s *Store) PopAuthorizationRequest(ctx context.Context, id string) (*oauth.AuthorizationRequest, error) {
	if id == "" {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("id"))
	}
	// The id comes from the request answering it, and an id the column cannot hold is one never
	// handed out, not a fault of the database's.
	if !isUuid(id) {
		return nil, oauth.ErrNotFound
	}

	request := &oauth.AuthorizationRequest{Id: id}
	query, targets := popRequestQuery, []any{
		&request.AccountId, &request.ClientId, &request.ClientName, &request.RedirectUri, &request.State,
		&request.CodeChallenge, &request.Resource, &request.Scope, &request.ExpiresAt,
	}
	var scanned identityScan
	if s.identity {
		query, targets = popRequestWithIdentityQuery, append(targets, scanned.targets()...)
	}
	err := s.db.QueryRowContext(ctx, query, id).Scan(targets...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, oauth.ErrNotFound
	}
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql query row (pop request): %w", err))
	}
	request.Identity = scanned.identity()

	return request, nil
}

func (s *Store) InsertAuthorizationCode(ctx context.Context, codeHash []byte, code *oauth.AuthorizationCode) error {
	if len(codeHash) == 0 {
		return altshiftErrors.NewWithTrace(empty_error.New("code hash"))
	}
	if code == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("authorization code"))
	}
	if code.Accountless {
		return s.insertAccountlessCode(ctx, codeHash, code)
	}
	if code.Identity != nil && !s.identity {
		return altshiftErrors.NewWithTrace(oauth.ErrIdentityNotKept)
	}
	nonce, emailAddress, methodReferences, authenticatedAt, err := identityColumns(code.Identity)
	if err != nil {
		return err
	}

	if _, err := s.db.ExecContext(ctx, deleteExpiredCodesQuery); err != nil {
		return altshiftErrors.NewWithTrace(fmt.Errorf("sql exec (delete expired codes): %w", err))
	}

	query, args := insertCodeQuery, []any{
		codeHash, code.AccountId, code.ClientId, code.RedirectUri, code.CodeChallenge, code.Resource, code.Scope, code.ExpiresAt,
	}
	if s.identity {
		query, args = insertCodeWithIdentityQuery, append(args, nonce, emailAddress, methodReferences, authenticatedAt)
	}
	if _, err := s.db.ExecContext(ctx, query, args...); err != nil {
		return altshiftErrors.NewWithTrace(fmt.Errorf("sql exec (insert code): %w", err))
	}

	return nil
}

// insertAccountlessCode keeps an accountless code in its own table, clearing the expired on the way:
// nothing else clears them, and each holds the address of someone the service keeps nothing else of.
func (s *Store) insertAccountlessCode(ctx context.Context, codeHash []byte, code *oauth.AuthorizationCode) error {
	if !s.accountless {
		return altshiftErrors.NewWithTrace(oauth.ErrAccountlessNotKept)
	}
	if code.AccountId == "" {
		return altshiftErrors.NewWithTrace(empty_error.New("subject"))
	}
	// Someone without an account is vouched for in an ID token alone.
	if code.Identity == nil {
		return altshiftErrors.NewWithTrace(nil_error.New("accountless code identity"))
	}
	if code.Resource != "" {
		return altshiftErrors.NewWithTrace(fmt.Errorf("%w: an accountless code for a resource", oauth.ErrAccountlessNotKept))
	}
	nonce, emailAddress, methodReferences, authenticatedAt, err := identityColumns(code.Identity)
	if err != nil {
		return err
	}
	if len(methodReferences) == 0 {
		return altshiftErrors.NewWithTrace(empty_error.New("accountless code method references"))
	}

	if _, err := s.db.ExecContext(ctx, deleteExpiredAccountlessCodesQuery); err != nil {
		return altshiftErrors.NewWithTrace(fmt.Errorf("sql exec (delete expired accountless codes): %w", err))
	}
	if _, err := s.db.ExecContext(
		ctx, insertAccountlessCodeQuery,
		codeHash, code.AccountId, code.ClientId, code.RedirectUri, code.CodeChallenge, code.Scope, code.ExpiresAt,
		nonce, emailAddress, methodReferences, authenticatedAt,
	); err != nil {
		return altshiftErrors.NewWithTrace(fmt.Errorf("sql exec (insert accountless code): %w", err))
	}

	return nil
}

// popAccountlessCode is the accountless code by its hash, removed, or ErrNotFound. The expired are
// cleared on the way, as on insertion: a code is redeemed as it arrives, and one that never was
// would otherwise wait for the next.
func (s *Store) popAccountlessCode(ctx context.Context, codeHash []byte) (*oauth.AuthorizationCode, error) {
	if _, err := s.db.ExecContext(ctx, deleteExpiredAccountlessCodesQuery); err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql exec (delete expired accountless codes): %w", err))
	}

	code := &oauth.AuthorizationCode{Accountless: true}
	var scanned identityScan
	err := s.db.QueryRowContext(ctx, popAccountlessCodeQuery, codeHash).Scan(append(
		[]any{&code.AccountId, &code.ClientId, &code.RedirectUri, &code.CodeChallenge, &code.Scope, &code.ExpiresAt},
		scanned.targets()...,
	)...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, oauth.ErrNotFound
	}
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql query row (pop accountless code): %w", err))
	}
	code.Identity = scanned.identity()

	return code, nil
}

func (s *Store) PopAuthorizationCode(ctx context.Context, codeHash []byte) (*oauth.AuthorizationCode, error) {
	if len(codeHash) == 0 {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("code hash"))
	}

	if s.accountless {
		code, err := s.popAccountlessCode(ctx, codeHash)
		if !errors.Is(err, oauth.ErrNotFound) {
			return code, err
		}
	}

	code := &oauth.AuthorizationCode{}
	query, targets := popCodeQuery, []any{
		&code.AccountId, &code.ClientId, &code.RedirectUri, &code.CodeChallenge, &code.Resource, &code.Scope, &code.ExpiresAt,
	}
	var scanned identityScan
	if s.identity {
		query, targets = popCodeWithIdentityQuery, append(targets, scanned.targets()...)
	}
	err := s.db.QueryRowContext(ctx, query, codeHash).Scan(targets...)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, oauth.ErrNotFound
	}
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql query row (pop code): %w", err))
	}
	code.Identity = scanned.identity()

	return code, nil
}

func (s *Store) InsertGrant(ctx context.Context, grant *oauth.Grant, refreshTokenHash []byte, refreshTokenExpiresAt time.Time) (string, error) {
	if grant == nil {
		return "", altshiftErrors.NewWithTrace(nil_error.New("grant"))
	}
	if len(refreshTokenHash) == 0 {
		return "", altshiftErrors.NewWithTrace(empty_error.New("refresh token hash"))
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", altshiftErrors.NewWithTrace(fmt.Errorf("sql begin tx: %w", err))
	}
	defer func() { _ = tx.Rollback() }()

	var id string
	if err := tx.QueryRowContext(
		ctx, insertGrantQuery,
		grant.AccountId, grant.ClientId, grant.Resource, grant.Scope, grant.KeyThumbprint, grant.CreatedAt,
	).Scan(&id); err != nil {
		return "", altshiftErrors.NewWithTrace(fmt.Errorf("sql query row (insert grant): %w", err))
	}

	if _, err := tx.ExecContext(ctx, insertRefreshTokenQuery, refreshTokenHash, id, refreshTokenExpiresAt); err != nil {
		return "", altshiftErrors.NewWithTrace(fmt.Errorf("sql exec (insert refresh token): %w", err))
	}

	if err := tx.Commit(); err != nil {
		return "", altshiftErrors.NewWithTrace(fmt.Errorf("sql commit: %w", err))
	}

	return id, nil
}

func (s *Store) RotateRefreshToken(
	ctx context.Context,
	refreshTokenHash []byte,
	newRefreshTokenHash []byte,
	newExpiresAt time.Time,
	now time.Time,
	check oauth.GrantCheck,
) (*oauth.Grant, error) {
	if len(refreshTokenHash) == 0 || len(newRefreshTokenHash) == 0 {
		return nil, altshiftErrors.NewWithTrace(empty_error.New("refresh token hash"))
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql begin tx: %w", err))
	}
	defer func() { _ = tx.Rollback() }()

	var (
		usedAt    sql.NullTime
		expiresAt time.Time
		revoked   bool
		grant     oauth.Grant
	)
	err = tx.QueryRowContext(ctx, selectRefreshTokenQuery, refreshTokenHash).Scan(
		&usedAt, &expiresAt, &grant.Id, &grant.AccountId, &grant.ClientId, &grant.Resource, &grant.Scope,
		&grant.KeyThumbprint, &grant.CreatedAt, &revoked,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, oauth.ErrNotFound
	}
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql query row (select refresh token): %w", err))
	}

	// Spent before: one of the two presenting it is not the client, and which cannot be told, so
	// the grant goes for both.
	if usedAt.Valid {
		if _, err := tx.ExecContext(ctx, revokeGrantQuery, grant.Id); err != nil {
			return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql exec (revoke grant): %w", err), grant.Id)
		}
		if err := tx.Commit(); err != nil {
			return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql commit: %w", err))
		}
		return nil, oauth.ErrRefreshTokenReused
	}

	if revoked || !now.Before(expiresAt) {
		return nil, oauth.ErrNotFound
	}

	// On the transaction's own connection, as a bounded pool may never free a second one, and as a
	// query of its own, which sees a lock of the account made while the rows were waited for.
	var locked bool
	err = tx.QueryRowContext(ctx, selectAccountLockedQuery, grant.AccountId).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, oauth.ErrAccountInactive
	}
	if err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql query row (select account): %w", err), grant.AccountId)
	}
	if locked {
		return nil, oauth.ErrAccountInactive
	}

	// Asked while the rows are locked, and before anything is written: a refusal rolls back and
	// leaves the token unspent.
	if check != nil {
		checked := grant
		if err := check(&checked); err != nil {
			return nil, err
		}
	}

	if _, err := tx.ExecContext(ctx, spendRefreshTokenQuery, now, refreshTokenHash); err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql exec (spend refresh token): %w", err))
	}
	if _, err := tx.ExecContext(ctx, insertRefreshTokenQuery, newRefreshTokenHash, grant.Id, newExpiresAt); err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql exec (insert refresh token): %w", err), grant.Id)
	}

	if err := tx.Commit(); err != nil {
		return nil, altshiftErrors.NewWithTrace(fmt.Errorf("sql commit: %w", err))
	}

	return &grant, nil
}

func (s *Store) RevokeRefreshToken(ctx context.Context, refreshTokenHash []byte) error {
	if len(refreshTokenHash) == 0 {
		return altshiftErrors.NewWithTrace(empty_error.New("refresh token hash"))
	}

	if _, err := s.db.ExecContext(ctx, revokeGrantOfRefreshTokenQuery, refreshTokenHash); err != nil {
		return altshiftErrors.NewWithTrace(fmt.Errorf("sql exec (revoke grant of refresh token): %w", err))
	}

	return nil
}

func (s *Store) AccountActive(ctx context.Context, accountId string) (bool, error) {
	if accountId == "" {
		return false, altshiftErrors.NewWithTrace(empty_error.New("account id"))
	}

	var locked bool
	err := s.db.QueryRowContext(ctx, selectAccountLockedQuery, accountId).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, altshiftErrors.NewWithTrace(fmt.Errorf("sql query row (select account): %w", err))
	}

	return !locked, nil
}

// isUuid says whether s is a UUID in the form Postgres writes one: 32 hexadecimal digits in groups of
// 8, 4, 4, 4 and 12, joined by hyphens.
func isUuid(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
				return false
			}
		}
	}
	return true
}
