// Package patch reads a SCIM PATCH request (RFC 7644 Section 3.5.2) into the change it makes to what a
// store keeps of a user or a group.
//
// The operations apply in order, and a change is what they come to together: a later operation on an
// attribute wins over an earlier one, and the members a group gains and loses are what is left after
// each operation has added and removed its own. A store applies the change whole or not at all.
//
// Both dialects Entra ID has spoken are read: operations with a path, and operations without one
// whose value is an object of attributes. A path to an attribute a store does not keep is no part of
// the change, since an identity provider sends whatever its mapping names; a path to one it keeps,
// written in a form not read here, is refused as invalidPath rather than dropped.
package patch

import (
	"bytes"
	"encoding/json/jsontext"
	"fmt"
	"slices"
	"strings"

	"github.com/altshiftab/authentication_go/pkg/scim"
	"github.com/altshiftab/authentication_go/pkg/scim/filter"
	"github.com/altshiftab/authentication_go/pkg/scim/types/resource"
)

// UserChange is what a PATCH request changes of a user. A nil field is not changed; a field set to ""
// is removed.
type UserChange struct {
	UserName    *string
	ExternalId  *string
	DisplayName *string
	GivenName   *string
	FamilyName  *string
	// WorkEmail is the user's work address, the address its account is known by.
	WorkEmail *string
	Active    *bool
}

// IsEmpty is whether the change changes nothing.
func (change *UserChange) IsEmpty() bool {
	return change == nil || *change == UserChange{}
}

// GroupChange is what a PATCH request changes of a group. A nil field is not changed; ExternalId set
// to "" is removed.
type GroupChange struct {
	DisplayName *string
	ExternalId  *string
	// ReplaceMembers says the group's members become Members, and no others. Otherwise AddMembers
	// join it and RemoveMembers leave it. Each list is of user ids, sorted, without repeats.
	ReplaceMembers bool
	Members        []string
	AddMembers     []string
	RemoveMembers  []string
}

// IsEmpty is whether the change changes nothing.
func (change *GroupChange) IsEmpty() bool {
	return change == nil ||
		(change.DisplayName == nil && change.ExternalId == nil && !change.ReplaceMembers &&
			len(change.AddMembers) == 0 && len(change.RemoveMembers) == 0)
}

const (
	opAdd     = "add"
	opReplace = "replace"
	opRemove  = "remove"
)

// maxOperations is the most operations a request is read with.
const maxOperations = 1000

// operations are the request's operations with their op lowercased, refusing what is not a PATCH
// request.
func operations(request *resource.PatchRequest) ([]*resource.PatchOperation, error) {
	if request == nil || len(request.Operations) == 0 {
		return nil, scim.BadRequest(scim.ScimTypeInvalidSyntax, "The request has no operations.")
	}
	if len(request.Operations) > maxOperations {
		return nil, scim.BadRequest(scim.ScimTypeTooMany, fmt.Sprintf("The request has more than %d operations.", maxOperations))
	}

	result := make([]*resource.PatchOperation, 0, len(request.Operations))
	for i, operation := range request.Operations {
		if operation == nil {
			return nil, scim.BadRequest(scim.ScimTypeInvalidSyntax, fmt.Sprintf("Operation %d is empty.", i))
		}

		op := strings.ToLower(operation.Op)
		switch op {
		case opAdd, opReplace, opRemove:
		default:
			return nil, scim.BadRequest(scim.ScimTypeInvalidSyntax, fmt.Sprintf("Operation %d has the op %q; expected add, replace or remove.", i, operation.Op))
		}

		result = append(result, &resource.PatchOperation{Op: op, Path: operation.Path, Value: operation.Value})
	}

	return result, nil
}

// apply runs each operation through applyPath, splitting one without a path into an operation on
// each of its value's attributes, in the order the value has them.
func apply(
	request *resource.PatchRequest,
	applyPath func(op string, path string, value jsontext.Value) error,
) error {
	ops, err := operations(request)
	if err != nil {
		return err
	}

	for i, operation := range ops {
		// An add or a replace says what it adds or replaces with (RFC 7644 Sections 3.5.2.1 and
		// 3.5.2.3): without a value, an operation on a list would empty it.
		if operation.Op != opRemove && operation.Value.Kind() == 0 {
			return scim.BadRequest(scim.ScimTypeInvalidSyntax, fmt.Sprintf("Operation %d has no value.", i))
		}

		if strings.TrimSpace(operation.Path) != "" {
			if err := applyPath(operation.Op, strings.TrimSpace(operation.Path), operation.Value); err != nil {
				return fmt.Errorf("operation %d: %w", i, err)
			}
			continue
		}

		if operation.Op == opRemove {
			return scim.BadRequest(scim.ScimTypeNoTarget, fmt.Sprintf("Operation %d removes without a path.", i))
		}

		var attributes []*attributeValue
		if err := decodeObject(operation.Value, &attributes); err != nil {
			return fmt.Errorf("operation %d: %w", i, err)
		}
		for _, attribute := range attributes {
			// The resource's own id, which Entra has sent back with a group's other attributes.
			if strings.EqualFold(attribute.name, "id") {
				continue
			}
			if err := applyPath(operation.Op, attribute.name, attribute.value); err != nil {
				return fmt.Errorf("operation %d: %s: %w", i, attribute.name, err)
			}
		}
	}

	return nil
}

type attributeValue struct {
	name  string
	value jsontext.Value
}

// decodeObject reads a JSON object's members in order.
func decodeObject(value jsontext.Value, attributes *[]*attributeValue) error {
	invalid := scim.BadRequest(scim.ScimTypeInvalidValue, "An operation without a path has an object of attributes as its value.")
	if value.Kind() != '{' {
		return invalid
	}

	decoder := jsontext.NewDecoder(bytes.NewReader(value))
	if _, err := decoder.ReadToken(); err != nil {
		return fmt.Errorf("%w: %w", invalid, err)
	}
	for decoder.PeekKind() != '}' {
		nameToken, err := decoder.ReadToken()
		if err != nil {
			return fmt.Errorf("%w: %w", invalid, err)
		}
		// Read before the value, which voids the token.
		name := nameToken.String()
		value, err := decoder.ReadValue()
		if err != nil {
			return fmt.Errorf("%w: %w", invalid, err)
		}
		*attributes = append(*attributes, &attributeValue{name: name, value: value.Clone()})
	}

	return nil
}

// stripSchema is the path without the schema's URN, and whether it names an attribute of another
// schema, an extension's, which is none of the store's.
func stripSchema(path string, schemaUrn string) (string, bool) {
	if prefix := schemaUrn + ":"; len(path) > len(prefix) && strings.EqualFold(path[:len(prefix)], prefix) {
		return path[len(prefix):], false
	}

	// A path naming another schema's attribute, or the extension as a whole. A core attribute's
	// name has no colon.
	if strings.HasPrefix(strings.ToLower(path), "urn:") {
		return path, true
	}

	return path, false
}

// decodeString is a value that is a string, or null for "".
func decodeString(value jsontext.Value, name string) (string, error) {
	switch value.Kind() {
	case 'n':
		return "", nil
	case '"':
		var result string
		if err := resource.Unmarshal(value, &result); err != nil {
			return "", err
		}
		return result, nil
	case '[':
		// A single-valued attribute sent as a list of one, which some clients do.
		var results []string
		if err := resource.Unmarshal(value, &results); err == nil && len(results) == 1 {
			return results[0], nil
		}
	default:
	}

	return "", scim.BadRequest(scim.ScimTypeInvalidValue, fmt.Sprintf("%s is a string.", name))
}

// decodeBool is a value that is a boolean, or the string "True" or "False" as Entra has sent one.
func decodeBool(value jsontext.Value, name string) (bool, error) {
	switch value.Kind() {
	case 't':
		return true, nil
	case 'f':
		return false, nil
	case '"':
		var result string
		if err := resource.Unmarshal(value, &result); err != nil {
			return false, err
		}
		switch strings.ToLower(result) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	default:
	}

	return false, scim.BadRequest(scim.ScimTypeInvalidValue, fmt.Sprintf("%s is true or false.", name))
}

func required(name string) error {
	return scim.BadRequest(scim.ScimTypeInvalidValue, fmt.Sprintf("%s is required, and cannot be removed.", name))
}

func pointer[T any](value T) *T {
	return &value
}

// workEmailPath and workEmailValuePath are the work address's paths, as filter.CanonicalPath writes
// them.
const (
	workEmailPath      = `emails[type eq "work"]`
	workEmailValuePath = `emails[type eq "work"].value`
)

// User is the change the request makes to a user.
func User(request *resource.PatchRequest) (*UserChange, error) {
	change := &UserChange{}
	err := apply(request, func(op string, rawPath string, value jsontext.Value) error {
		path, other := stripSchema(rawPath, scim.SchemaUser)
		if other {
			return nil
		}

		canonical, err := filter.CanonicalPath(path, scim.SchemaUser)
		if err != nil {
			// A path that cannot be read to an attribute the store does not keep is no part of the
			// change, as one that can be is not.
			if !slices.Contains(keptUserAttributes, attributeOf(path)) {
				return nil
			}
			return unreadablePath(rawPath, err)
		}

		return applyUserPath(change, op, rawPath, canonical, value)
	})
	if err != nil {
		return nil, err
	}

	return change, nil
}

// The attributes a change is made of, or that it refuses to change, as a canonical path names them.
const (
	attributeUserName    = "username"
	attributeExternalId  = "externalid"
	attributeDisplayName = "displayname"
	attributeName        = "name"
	attributeEmails      = "emails"
	attributeActive      = "active"
	attributeId          = "id"
	attributeMembers     = "members"
)

// keptUserAttributes and keptGroupAttributes are the attributes a change to a user or a group is made
// of, or that it refuses to change.
var (
	keptUserAttributes = []string{
		attributeUserName, attributeExternalId, attributeDisplayName, attributeName, attributeEmails, attributeActive, attributeId,
	}
	keptGroupAttributes = []string{attributeDisplayName, attributeExternalId, attributeMembers, attributeId}
)

// attributeOf is the attribute a path is to, lowercased: its name, without a value filter or a
// sub-attribute.
func attributeOf(path string) string {
	if end := strings.IndexAny(path, "[."); end >= 0 {
		path = path[:end]
	}
	return strings.ToLower(strings.TrimSpace(path))
}

// invalidPath refuses a path to an attribute the store keeps, written in a form not read here. The
// path is quoted without its value filter, which may name an address.
func invalidPath(rawPath string, reason string) error {
	return scim.BadRequest(scim.ScimTypeInvalidPath, fmt.Sprintf("The path %q is not supported: %s.", filter.DescribePath(rawPath), reason))
}

// unreadablePath refuses a path that could not be read, as invalidPath.
func unreadablePath(rawPath string, err error) error {
	return fmt.Errorf("%w: %w", scim.BadRequest(scim.ScimTypeInvalidPath, fmt.Sprintf("The path %q is not supported.", filter.DescribePath(rawPath))), err)
}

func applyUserPath(change *UserChange, op string, rawPath string, path string, value jsontext.Value) error {
	switch path {
	case attributeActive:
		if op == opRemove {
			return required("active")
		}
		active, err := decodeBool(value, "active")
		if err != nil {
			return err
		}
		change.Active = &active
	case attributeUserName:
		if op == opRemove {
			return required("userName")
		}
		userName, err := decodeString(value, "userName")
		if err != nil {
			return err
		}
		if userName == "" {
			return required("userName")
		}
		change.UserName = &userName
	case attributeExternalId:
		return setString(&change.ExternalId, op, value, "externalId")
	case attributeDisplayName:
		return setString(&change.DisplayName, op, value, "displayName")
	case "name.givenname":
		return setString(&change.GivenName, op, value, "name.givenName")
	case "name.familyname":
		return setString(&change.FamilyName, op, value, "name.familyName")
	case attributeName:
		return applyName(change, op, value)
	case attributeEmails:
		return applyEmails(change, op, value)
	case workEmailValuePath:
		return setString(&change.WorkEmail, op, value, workEmailValuePath)
	case workEmailPath:
		return applyWorkEmail(change, op, value)
	case "emails.value":
		return invalidPath(rawPath, "which address is meant is not said")
	case attributeId:
		return scim.BadRequest(scim.ScimTypeMutability, "id cannot be changed.")
	}

	// A value filter on emails other than by type, whose address is not known to be the work one.
	if strings.HasPrefix(path, "emails[") && !strings.HasPrefix(path, `emails[type eq "`) {
		return invalidPath(rawPath, "addresses are selected by type alone")
	}

	// Anything else is an attribute the store does not keep: the other parts of a name, the other
	// addresses, the work address's type and primary flag, and the attributes no store here has.
	return nil
}

// setString sets or removes a string attribute.
func setString(field **string, op string, value jsontext.Value, name string) error {
	if op == opRemove {
		*field = pointer("")
		return nil
	}

	result, err := decodeString(value, name)
	if err != nil {
		return err
	}
	*field = &result

	return nil
}

// applyName sets the parts of a name the value has, for an add or a replace, leaving a part the value
// does not have as it is (RFC 7644 Section 3.5.2.3); and removes them all, for a remove.
func applyName(change *UserChange, op string, value jsontext.Value) error {
	if op == opRemove {
		change.GivenName = pointer("")
		change.FamilyName = pointer("")
		return nil
	}

	if value.Kind() != '{' {
		return scim.BadRequest(scim.ScimTypeInvalidValue, "name is an object.")
	}

	var parts []*attributeValue
	if err := decodeObject(value, &parts); err != nil {
		return err
	}

	for _, part := range parts {
		switch strings.ToLower(part.name) {
		case "givenname":
			if err := setString(&change.GivenName, op, part.value, "name.givenName"); err != nil {
				return err
			}
		case "familyname":
			if err := setString(&change.FamilyName, op, part.value, "name.familyName"); err != nil {
				return err
			}
		}
	}

	return nil
}

// decodeEmails is a value that is a list of addresses, or one address.
func decodeEmails(value jsontext.Value) ([]*resource.Email, error) {
	switch value.Kind() {
	case '[':
		var emails []*resource.Email
		if err := resource.Unmarshal(value, &emails); err != nil {
			return nil, err
		}
		return emails, nil
	case '{':
		var email resource.Email
		if err := resource.Unmarshal(value, &email); err != nil {
			return nil, err
		}
		return []*resource.Email{&email}, nil
	case 'n', 0:
		// None named: a remove without a value, which removes them all.
		return nil, nil
	default:
	}

	return nil, scim.BadRequest(scim.ScimTypeInvalidValue, "emails is a list of addresses.")
}

// applyEmails applies an operation on the addresses as a whole. Of them, the work address is kept: an
// add with one sets it, a replace sets it or removes it where the new addresses have none, and a
// remove removes it where it is among those removed, or where no address is named.
func applyEmails(change *UserChange, op string, value jsontext.Value) error {
	emails, err := decodeEmails(value)
	if err != nil {
		return err
	}
	workEmail := (&resource.User{Emails: emails}).WorkEmail()

	switch op {
	case opAdd:
		if workEmail != "" {
			change.WorkEmail = &workEmail
		}
	case opReplace:
		change.WorkEmail = &workEmail
	case opRemove:
		if len(emails) == 0 || workEmail != "" {
			change.WorkEmail = pointer("")
		}
	}

	return nil
}

// applyWorkEmail applies an operation on the work address as a whole, of which its value is kept.
func applyWorkEmail(change *UserChange, op string, value jsontext.Value) error {
	if op == opRemove {
		change.WorkEmail = pointer("")
		return nil
	}

	emails, err := decodeEmails(value)
	if err != nil {
		return err
	}
	if len(emails) != 1 || emails[0] == nil {
		return scim.BadRequest(scim.ScimTypeInvalidValue, "The work address is one address.")
	}
	change.WorkEmail = pointer(emails[0].Value)

	return nil
}

// members follows a group's membership through the operations.
type members struct {
	replace bool
	set     map[string]bool // the members, where replace
	add     map[string]bool
	remove  map[string]bool
}

func (m *members) join(ids []string) {
	for _, id := range ids {
		if m.replace {
			m.set[id] = true
			continue
		}
		m.add[id] = true
		delete(m.remove, id)
	}
}

func (m *members) leave(ids []string) {
	for _, id := range ids {
		if m.replace {
			delete(m.set, id)
			continue
		}
		m.remove[id] = true
		delete(m.add, id)
	}
}

func (m *members) become(ids []string) {
	m.replace = true
	m.set = make(map[string]bool)
	m.add = make(map[string]bool)
	m.remove = make(map[string]bool)
	for _, id := range ids {
		m.set[id] = true
	}
}

func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	return keys
}

// decodeMembers is a value that is a list of members, or one member, by id.
func decodeMembers(value jsontext.Value) ([]string, error) {
	var list []*resource.Member
	switch value.Kind() {
	case '[':
		if err := resource.Unmarshal(value, &list); err != nil {
			return nil, err
		}
	case '{':
		var member resource.Member
		if err := resource.Unmarshal(value, &member); err != nil {
			return nil, err
		}
		list = []*resource.Member{&member}
	case 'n', 0:
		return nil, nil
	default:
		return nil, scim.BadRequest(scim.ScimTypeInvalidValue, "members is a list of members.")
	}

	// Not nil, even for an empty list, which names no member rather than none at all.
	ids := make([]string, 0, len(list))
	for _, member := range list {
		if member == nil || member.Value == "" {
			return nil, scim.BadRequest(scim.ScimTypeInvalidValue, "A member is named by its value, the user's id.")
		}
		ids = append(ids, member.Value)
	}

	return ids, nil
}

// Group is the change the request makes to a group.
func Group(request *resource.PatchRequest) (*GroupChange, error) {
	change := &GroupChange{}
	membership := &members{add: make(map[string]bool), remove: make(map[string]bool)}

	err := apply(request, func(op string, rawPath string, value jsontext.Value) error {
		path, other := stripSchema(rawPath, scim.SchemaGroup)
		if other {
			return nil
		}

		canonical, err := filter.CanonicalPath(path, scim.SchemaGroup)
		if err != nil {
			if !slices.Contains(keptGroupAttributes, attributeOf(path)) {
				return nil
			}
			return unreadablePath(rawPath, err)
		}

		switch canonical {
		case attributeDisplayName:
			if op == opRemove {
				return required("displayName")
			}
			displayName, err := decodeString(value, "displayName")
			if err != nil {
				return err
			}
			if displayName == "" {
				return required("displayName")
			}
			change.DisplayName = &displayName
			return nil
		case attributeExternalId:
			return setString(&change.ExternalId, op, value, "externalId")
		case attributeMembers:
			ids, err := decodeMembers(value)
			if err != nil {
				return err
			}
			switch op {
			case opAdd:
				membership.join(ids)
			case opReplace:
				membership.become(ids)
			case opRemove:
				// Without members named, every member leaves (RFC 7644 Section 3.5.2.2). An empty
				// list names none, and removes none.
				if ids == nil {
					membership.become(nil)
				} else {
					membership.leave(ids)
				}
			}
			return nil
		case attributeId:
			return scim.BadRequest(scim.ScimTypeMutability, "id cannot be changed.")
		}

		// A member named in the path, as Entra once removed them.
		if strings.HasPrefix(canonical, `members[value eq "`) && strings.HasSuffix(canonical, `"]`) {
			if op != opRemove {
				return invalidPath(rawPath, "a member is added in the value")
			}
			id, ok := memberIdOfPath(path)
			if !ok {
				return invalidPath(rawPath, "it names no member")
			}
			membership.leave([]string{id})
			return nil
		}
		// The members' sub-attributes, or members selected otherwise: not an attribute whose name
		// merely begins as theirs does.
		if strings.HasPrefix(canonical, "members[") || strings.HasPrefix(canonical, "members.") {
			return invalidPath(rawPath, "members are added and removed as a whole or by value")
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	if membership.replace {
		change.ReplaceMembers = true
		change.Members = sortedKeys(membership.set)
	} else {
		change.AddMembers = sortedKeys(membership.add)
		change.RemoveMembers = sortedKeys(membership.remove)
	}

	return change, nil
}

// memberIdOfPath is the id in `members[value eq "<id>"]`, as written: an id is compared exactly,
// which the canonical path, lowercased, does not keep.
func memberIdOfPath(path string) (string, bool) {
	open := strings.IndexByte(path, '"')
	closing := strings.LastIndexByte(path, '"')
	if open < 0 || closing <= open {
		return "", false
	}

	var id string
	if err := resource.Unmarshal([]byte(path[open:closing+1]), &id); err != nil || id == "" {
		return "", false
	}

	return id, true
}
