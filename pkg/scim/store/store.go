// Package store is what a service implements for the SCIM endpoint: where its users and groups are
// kept, and who may present a token.
//
// A store refuses in SCIM's terms, with a *scim.Error: scim.NotFound for a resource it does not have,
// or will not show this caller; scim.Conflict for a value another resource has; scim.BadRequest for a
// value it will not take, saying why in the detail an administrator reads in the identity provider's
// provisioning log. Any other error is answered as a server error.
package store

import (
	"context"

	"github.com/altshiftab/authentication_go/pkg/scim"
	"github.com/altshiftab/authentication_go/pkg/scim/filter"
	"github.com/altshiftab/authentication_go/pkg/scim/patch"
	"github.com/altshiftab/authentication_go/pkg/scim/types/resource"
)

// TokenVerifier admits the tokens a store knows.
type TokenVerifier interface {
	// Verify is the caller whose token hashes to tokenHash. A token it does not know, or that has
	// expired or been revoked, it refuses with an error wrapping token.ErrRefused.
	Verify(ctx context.Context, tokenHash []byte) (*scim.Caller, error)
}

// Query is a query for a page of resources.
type Query struct {
	// Conditions all hold of every resource on the page.
	Conditions []*filter.Condition
	// StartIndex is the 1-based index of the first resource on the page, in a stable order of the
	// store's.
	StartIndex int
	// Count is the most resources the page holds. Zero asks for TotalResults alone.
	Count int
	// WithMembers says the groups are wanted with their members.
	WithMembers bool
}

// Page is a page of a query's resources.
type Page[T any] struct {
	Resources []T
	// TotalResults is how many resources the query matches, on this page and the others.
	TotalResults int
}

// UserStore keeps users. Every resource it returns carries its id and meta.created and
// meta.lastModified; the endpoint fills in the rest of meta.
type UserStore interface {
	// CreateUser creates the user, and returns it as it was created.
	CreateUser(ctx context.Context, caller *scim.Caller, user *resource.User) (*resource.User, error)
	ReadUser(ctx context.Context, id string) (*resource.User, error)
	ListUsers(ctx context.Context, query *Query) (*Page[*resource.User], error)
	// UpdateUser applies the change whole, or not at all, and returns the user as it then is.
	UpdateUser(ctx context.Context, caller *scim.Caller, id string, change *patch.UserChange) (*resource.User, error)
	DeleteUser(ctx context.Context, caller *scim.Caller, id string) error
}

// GroupStore keeps groups, whose members are users of the UserStore.
type GroupStore interface {
	// CreateGroup creates the group, with its members, and returns it as it was created.
	CreateGroup(ctx context.Context, caller *scim.Caller, group *resource.Group) (*resource.Group, error)
	// ReadGroup is the group, with its members where withMembers says so.
	ReadGroup(ctx context.Context, id string, withMembers bool) (*resource.Group, error)
	ListGroups(ctx context.Context, query *Query) (*Page[*resource.Group], error)
	// UpdateGroup applies the change whole, or not at all. A member to add that is not a user of the
	// store refuses the change; one to remove that is not a member is no part of it.
	UpdateGroup(ctx context.Context, caller *scim.Caller, id string, change *patch.GroupChange) error
	DeleteGroup(ctx context.Context, caller *scim.Caller, id string) error
}
