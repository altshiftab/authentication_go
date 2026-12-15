// Package resource is what SCIM's requests and responses carry: users, groups, the list a query
// answers with, and the PATCH request.
//
// A user and a group are what a store keeps of them, which is less than SCIM defines: the attributes
// a store does not keep are read from a request and dropped, never refused, since an identity
// provider sends whatever its mapping names.
package resource

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strings"
	"time"

	"github.com/altshiftab/authentication_go/pkg/scim"
	"github.com/altshiftab/authentication_go/pkg/scim/projection"
)

// EmailTypeWork is the type of the address a user's account is known by.
const EmailTypeWork = "work"

// User is a user as SCIM's core User schema has it, of the attributes a store keeps.
type User struct {
	Schemas    []string `json:"schemas,omitzero"`
	Id         string   `json:"id,omitzero"`
	ExternalId string   `json:"externalId,omitzero"`
	UserName   string   `json:"userName,omitzero"`
	Name       *Name    `json:"name,omitzero"`
	// DisplayName is the name to show for the user.
	DisplayName string `json:"displayName,omitzero"`
	// Active is nil where a request does not say, which is true, and is always set in a response.
	Active *bool    `json:"active,omitzero"`
	Emails []*Email `json:"emails,omitzero"`
	Meta   *Meta    `json:"meta,omitzero"`
}

// Name is a user's name, of the parts a store keeps.
type Name struct {
	Formatted  string `json:"formatted,omitzero"`
	GivenName  string `json:"givenName,omitzero"`
	FamilyName string `json:"familyName,omitzero"`
}

// Email is one of a user's addresses.
type Email struct {
	Value   string `json:"value,omitzero"`
	Type    string `json:"type,omitzero"`
	Primary bool   `json:"primary,omitzero"`
}

// Group is a group as SCIM's core Group schema has it.
type Group struct {
	Schemas     []string `json:"schemas,omitzero"`
	Id          string   `json:"id,omitzero"`
	ExternalId  string   `json:"externalId,omitzero"`
	DisplayName string   `json:"displayName,omitzero"`
	// Members is nil where they were not asked for, and empty for a group without any.
	Members []*Member `json:"members,omitzero"`
	Meta    *Meta     `json:"meta,omitzero"`
}

// Member is a member of a group, by the user's id.
type Member struct {
	Value   string `json:"value,omitzero"`
	Ref     string `json:"$ref,omitzero"`
	Display string `json:"display,omitzero"`
	Type    string `json:"type,omitzero"`
}

// Meta is a resource's metadata.
type Meta struct {
	ResourceType string     `json:"resourceType,omitzero"`
	Created      *time.Time `json:"created,omitzero"`
	LastModified *time.Time `json:"lastModified,omitzero"`
	Location     string     `json:"location,omitzero"`
}

// ListResponse is what a query answers with, RFC 7644 Section 3.4.2.
type ListResponse struct {
	Schemas      []string         `json:"schemas"`
	TotalResults int              `json:"totalResults"`
	StartIndex   int              `json:"startIndex"`
	ItemsPerPage int              `json:"itemsPerPage"`
	Resources    []jsontext.Value `json:"Resources"`
}

// PatchRequest is a PATCH request's body, RFC 7644 Section 3.5.2.
type PatchRequest struct {
	Schemas    []string          `json:"schemas"`
	Operations []*PatchOperation `json:"Operations"`
}

// PatchOperation is one operation of a PATCH request. Op is matched without regard to case: Entra
// sends "Add", "Replace" and "Remove".
type PatchOperation struct {
	Op    string         `json:"op"`
	Path  string         `json:"path,omitzero"`
	Value jsontext.Value `json:"value,omitzero"`
}

// unmarshalOptions are how a request's body is read. Attribute names are case-insensitive (RFC 7643
// Section 2.1), and a member no type here names is an attribute the store does not keep.
var unmarshalOptions = json.JoinOptions(
	json.MatchCaseInsensitiveNames(true),
	json.RejectUnknownMembers(false),
)

// Unmarshal reads a request's body into value, refusing what is not JSON of its shape as SCIM's
// invalidSyntax.
func Unmarshal(data []byte, value any) error {
	if err := json.Unmarshal(data, value, unmarshalOptions); err != nil {
		return fmt.Errorf("%w: %w", scim.BadRequest(scim.ScimTypeInvalidSyntax, "The body is not a SCIM request: "+err.Error()), err)
	}

	return nil
}

// WorkEmail is the value of the user's work address, the address its account is known by, or "" where
// it has none.
func (user *User) WorkEmail() string {
	if user == nil {
		return ""
	}

	for _, email := range user.Emails {
		if email != nil && strings.EqualFold(email.Type, EmailTypeWork) {
			return email.Value
		}
	}

	return ""
}

// IsActive is whether the user is active, which it is unless it says otherwise.
func (user *User) IsActive() bool {
	return user == nil || user.Active == nil || *user.Active
}

// Project is the user with only the attributes the projection includes; id and schemas are always
// there.
func (user *User) Project(projection *projection.Projection) *User {
	if user == nil {
		return nil
	}

	projected := &User{Schemas: user.Schemas, Id: user.Id}
	if projection.Includes("externalId") {
		projected.ExternalId = user.ExternalId
	}
	if projection.Includes("userName") {
		projected.UserName = user.UserName
	}
	if projection.Includes("name") {
		projected.Name = user.Name
	}
	if projection.Includes("displayName") {
		projected.DisplayName = user.DisplayName
	}
	if projection.Includes("active") {
		projected.Active = user.Active
	}
	if projection.Includes("emails") {
		projected.Emails = user.Emails
	}
	if projection.Includes("meta") {
		projected.Meta = user.Meta
	}

	return projected
}

// Project is the group with only the attributes the projection includes; id and schemas are always
// there.
func (group *Group) Project(projection *projection.Projection) *Group {
	if group == nil {
		return nil
	}

	projected := &Group{Schemas: group.Schemas, Id: group.Id}
	if projection.Includes("externalId") {
		projected.ExternalId = group.ExternalId
	}
	if projection.Includes("displayName") {
		projected.DisplayName = group.DisplayName
	}
	if projection.Includes("members") {
		projected.Members = group.Members
	}
	if projection.Includes("meta") {
		projected.Meta = group.Meta
	}

	return projected
}
