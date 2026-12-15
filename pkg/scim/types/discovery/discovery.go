// Package discovery is what a SCIM service provider says of itself (RFC 7644 Section 4): what it
// supports, the resource types it serves, and the schemas of those, of the attributes it keeps.
package discovery

import (
	"github.com/altshiftab/authentication_go/pkg/scim"
	"github.com/altshiftab/authentication_go/pkg/scim/types/resource"
)

// ServiceProviderConfig is the service provider's configuration, RFC 7643 Section 5.
type ServiceProviderConfig struct {
	Schemas               []string                `json:"schemas"`
	DocumentationUri      string                  `json:"documentationUri,omitzero"`
	Patch                 *Supported              `json:"patch"`
	Bulk                  *Bulk                   `json:"bulk"`
	Filter                *Filter                 `json:"filter"`
	ChangePassword        *Supported              `json:"changePassword"`
	Sort                  *Supported              `json:"sort"`
	Etag                  *Supported              `json:"etag"`
	AuthenticationSchemes []*AuthenticationScheme `json:"authenticationSchemes"`
	Meta                  *resource.Meta          `json:"meta,omitzero"`
}

// Supported is whether a feature is.
type Supported struct {
	Supported bool `json:"supported"`
}

// Bulk is the bulk feature's configuration.
type Bulk struct {
	Supported      bool `json:"supported"`
	MaxOperations  int  `json:"maxOperations"`
	MaxPayloadSize int  `json:"maxPayloadSize"`
}

// Filter is the filter feature's configuration.
type Filter struct {
	Supported  bool `json:"supported"`
	MaxResults int  `json:"maxResults"`
}

// AuthenticationScheme is a way the service provider authenticates its clients.
type AuthenticationScheme struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Description string `json:"description"`
	SpecUri     string `json:"specUri,omitzero"`
	Primary     bool   `json:"primary,omitzero"`
}

// ResourceType is a resource type the service provider serves, RFC 7643 Section 6.
type ResourceType struct {
	Schemas     []string       `json:"schemas"`
	Id          string         `json:"id"`
	Name        string         `json:"name"`
	Endpoint    string         `json:"endpoint"`
	Description string         `json:"description,omitzero"`
	Schema      string         `json:"schema"`
	Meta        *resource.Meta `json:"meta,omitzero"`
}

// Schema is a resource's schema, RFC 7643 Section 7.
type Schema struct {
	Schemas     []string       `json:"schemas"`
	Id          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description,omitzero"`
	Attributes  []*Attribute   `json:"attributes"`
	Meta        *resource.Meta `json:"meta,omitzero"`
}

// Attribute is an attribute of a schema. Its booleans are always written, false as much as true.
type Attribute struct {
	Name            string       `json:"name"`
	Type            string       `json:"type"`
	SubAttributes   []*Attribute `json:"subAttributes,omitzero"`
	MultiValued     bool         `json:"multiValued"`
	Description     string       `json:"description,omitzero"`
	Required        bool         `json:"required"`
	CanonicalValues []string     `json:"canonicalValues,omitzero"`
	CaseExact       bool         `json:"caseExact"`
	Mutability      string       `json:"mutability"`
	Returned        string       `json:"returned"`
	Uniqueness      string       `json:"uniqueness"`
	ReferenceTypes  []string     `json:"referenceTypes,omitzero"`
}

// The values of an attribute's characteristics, RFC 7643 Section 7.
const (
	TypeString          = "string"
	TypeBoolean         = "boolean"
	TypeComplex         = "complex"
	TypeReference       = "reference"
	MutabilityReadWrite = "readWrite"
	MutabilityImmutable = "immutable"
	ReturnedDefault     = "default"
	UniquenessNone      = "none"
	UniquenessServer    = "server"
)

// NewServiceProviderConfig is the configuration of a provider that supports PATCH and filtering, of
// at most maxResults resources a page, and authenticates by bearer token.
func NewServiceProviderConfig(maxResults int) *ServiceProviderConfig {
	return &ServiceProviderConfig{
		Schemas:        []string{scim.SchemaServiceProviderConfig},
		Patch:          &Supported{Supported: true},
		Bulk:           &Bulk{},
		Filter:         &Filter{Supported: true, MaxResults: maxResults},
		ChangePassword: &Supported{},
		Sort:           &Supported{},
		Etag:           &Supported{},
		AuthenticationSchemes: []*AuthenticationScheme{
			{
				Type:        "oauthbearertoken",
				Name:        "OAuth Bearer Token",
				Description: "Authentication by a bearer token issued for the identity provider.",
				SpecUri:     "https://www.rfc-editor.org/info/rfc6750",
				Primary:     true,
			},
		},
		Meta: &resource.Meta{ResourceType: "ServiceProviderConfig"},
	}
}

// UserResourceType and GroupResourceType are the resource types of users and groups.
func UserResourceType() *ResourceType {
	return &ResourceType{
		Schemas:     []string{scim.SchemaResourceType},
		Id:          scim.ResourceTypeUser,
		Name:        scim.ResourceTypeUser,
		Endpoint:    "/Users",
		Description: "A user, who is a member of the service.",
		Schema:      scim.SchemaUser,
		Meta:        &resource.Meta{ResourceType: "ResourceType"},
	}
}

func GroupResourceType() *ResourceType {
	return &ResourceType{
		Schemas:     []string{scim.SchemaResourceType},
		Id:          scim.ResourceTypeGroup,
		Name:        scim.ResourceTypeGroup,
		Endpoint:    "/Groups",
		Description: "A group of users.",
		Schema:      scim.SchemaGroup,
		Meta:        &resource.Meta{ResourceType: "ResourceType"},
	}
}

func stringAttribute(name string, description string) *Attribute {
	return &Attribute{
		Name:        name,
		Type:        TypeString,
		Description: description,
		Mutability:  MutabilityReadWrite,
		Returned:    ReturnedDefault,
		Uniqueness:  UniquenessNone,
	}
}

// UserSchema is the core User schema, of the attributes a user here has.
func UserSchema() *Schema {
	userName := stringAttribute("userName", "The name the identity provider knows the user by.")
	userName.Required = true
	userName.Uniqueness = UniquenessServer

	givenName := stringAttribute("givenName", "The user's given name.")
	familyName := stringAttribute("familyName", "The user's family name.")

	emailValue := stringAttribute("value", "The address.")
	emailType := stringAttribute("type", `The address's type. The account is known by the "work" one.`)
	emailType.CanonicalValues = []string{resource.EmailTypeWork}
	emailPrimary := &Attribute{
		Name:        "primary",
		Type:        TypeBoolean,
		Description: "Whether the address is the user's primary one.",
		Mutability:  MutabilityReadWrite,
		Returned:    ReturnedDefault,
		Uniqueness:  UniquenessNone,
	}

	return &Schema{
		Schemas:     []string{scim.SchemaSchema},
		Id:          scim.SchemaUser,
		Name:        scim.ResourceTypeUser,
		Description: "A user, who is a member of the service.",
		Attributes: []*Attribute{
			userName,
			{
				Name:          "name",
				Type:          TypeComplex,
				SubAttributes: []*Attribute{givenName, familyName},
				Description:   "The user's name.",
				Mutability:    MutabilityReadWrite,
				Returned:      ReturnedDefault,
				Uniqueness:    UniquenessNone,
			},
			stringAttribute("displayName", "The name to show for the user."),
			{
				Name:        "active",
				Type:        TypeBoolean,
				Description: "Whether the user may sign in.",
				Mutability:  MutabilityReadWrite,
				Returned:    ReturnedDefault,
				Uniqueness:  UniquenessNone,
			},
			{
				Name:          "emails",
				Type:          TypeComplex,
				SubAttributes: []*Attribute{emailValue, emailType, emailPrimary},
				MultiValued:   true,
				Description:   `The user's addresses, of which the "work" one is kept.`,
				Mutability:    MutabilityReadWrite,
				Returned:      ReturnedDefault,
				Uniqueness:    UniquenessNone,
			},
		},
		Meta: &resource.Meta{ResourceType: "Schema"},
	}
}

// GroupSchema is the core Group schema.
func GroupSchema() *Schema {
	displayName := stringAttribute("displayName", "The group's name.")
	displayName.Required = true

	memberValue := stringAttribute("value", "The member's id.")
	memberValue.Mutability = MutabilityImmutable
	memberRef := &Attribute{
		Name:           "$ref",
		Type:           TypeReference,
		ReferenceTypes: []string{scim.ResourceTypeUser},
		Description:    "The member's URI.",
		Mutability:     MutabilityImmutable,
		Returned:       ReturnedDefault,
		Uniqueness:     UniquenessNone,
	}
	memberType := stringAttribute("type", "The member's resource type.")
	memberType.CanonicalValues = []string{scim.ResourceTypeUser}
	memberType.Mutability = MutabilityImmutable

	return &Schema{
		Schemas:     []string{scim.SchemaSchema},
		Id:          scim.SchemaGroup,
		Name:        scim.ResourceTypeGroup,
		Description: "A group of users.",
		Attributes: []*Attribute{
			displayName,
			{
				Name:          "members",
				Type:          TypeComplex,
				SubAttributes: []*Attribute{memberValue, memberRef, memberType},
				MultiValued:   true,
				Description:   "The group's members.",
				Mutability:    MutabilityReadWrite,
				Returned:      ReturnedDefault,
				Uniqueness:    UniquenessNone,
			},
		},
		Meta: &resource.Meta{ResourceType: "Schema"},
	}
}
