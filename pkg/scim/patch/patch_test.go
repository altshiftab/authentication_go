package patch

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/altshiftab/authentication_go/pkg/scim"
	"github.com/altshiftab/authentication_go/pkg/scim/types/resource"
)

func request(t *testing.T, body string) *resource.PatchRequest {
	t.Helper()

	var patchRequest resource.PatchRequest
	if err := resource.Unmarshal([]byte(body), &patchRequest); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	return &patchRequest
}

func ptr[T any](value T) *T {
	return &value
}

func TestUser(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		body         string
		want         *UserChange
		wantScimType string
	}{
		{
			name: "Entra's update of an address and a name",
			body: `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[
				{"op":"Replace","path":"emails[type eq \"work\"].value","value":"updated@example.com"},
				{"op":"Replace","path":"name.familyName","value":"updatedFamilyName"}]}`,
			want: &UserChange{WorkEmail: ptr("updated@example.com"), FamilyName: ptr("updatedFamilyName")},
		},
		{
			name: "Entra's deactivation",
			body: `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":false}]}`,
			want: &UserChange{Active: ptr(false)},
		},
		{
			name: "a deactivation said as a string, as Entra once did",
			body: `{"Operations":[{"op":"Replace","path":"active","value":"False"}]}`,
			want: &UserChange{Active: ptr(false)},
		},
		{
			name: "an add of the external id",
			body: `{"Operations":[{"op":"Add","path":"externalId","value":"e1"}]}`,
			want: &UserChange{ExternalId: ptr("e1")},
		},
		{
			name: "without a path, with dotted and prefixed names",
			body: `{"Operations":[{"op":"replace","value":{
				"active":true,
				"name.givenName":"Given",
				"urn:ietf:params:scim:schemas:core:2.0:User:displayName":"Shown",
				"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department":"Ignored",
				"title":"Ignored"}}]}`,
			want: &UserChange{Active: ptr(true), GivenName: ptr("Given"), DisplayName: ptr("Shown")},
		},
		{
			name: "a later operation wins",
			body: `{"Operations":[
				{"op":"replace","path":"displayName","value":"First"},
				{"op":"remove","path":"displayName"},
				{"op":"add","path":"displayName","value":"Last"}]}`,
			want: &UserChange{DisplayName: ptr("Last")},
		},
		{
			name: "a name replaced leaves the part not given (RFC 7644 Section 3.5.2.3)",
			body: `{"Operations":[{"op":"replace","path":"name","value":{"givenName":"Given","formatted":"Ignored"}}]}`,
			want: &UserChange{GivenName: ptr("Given")},
		},
		{
			name: "a name replaced without a path leaves the part not given",
			body: `{"Operations":[{"op":"replace","value":{"name":{"familyName":"Family"}}}]}`,
			want: &UserChange{FamilyName: ptr("Family")},
		},
		{
			name: "a name added sets the parts given",
			body: `{"Operations":[{"op":"add","path":"name","value":{"familyName":"Family"}}]}`,
			want: &UserChange{FamilyName: ptr("Family")},
		},
		{
			name: "a name removed",
			body: `{"Operations":[{"op":"remove","path":"name"}]}`,
			want: &UserChange{GivenName: ptr(""), FamilyName: ptr("")},
		},
		{
			name: "the addresses replaced, the work one among them",
			body: `{"Operations":[{"op":"replace","path":"emails","value":[{"type":"home","value":"h@example.org"},{"type":"Work","value":"w@example.com","primary":true}]}]}`,
			want: &UserChange{WorkEmail: ptr("w@example.com")},
		},
		{
			name: "the addresses replaced without a work one",
			body: `{"Operations":[{"op":"replace","path":"emails","value":[{"type":"home","value":"h@example.org"}]}]}`,
			want: &UserChange{WorkEmail: ptr("")},
		},
		{
			name: "an address added that is not the work one",
			body: `{"Operations":[{"op":"add","path":"emails","value":[{"type":"home","value":"h@example.org"}]}]}`,
			want: &UserChange{},
		},
		{
			name: "the work address replaced whole",
			body: `{"Operations":[{"op":"replace","path":"emails[type eq \"work\"]","value":{"type":"work","value":"w@example.com"}}]}`,
			want: &UserChange{WorkEmail: ptr("w@example.com")},
		},
		{
			name: "the work address removed",
			body: `{"Operations":[{"op":"remove","path":"emails[type eq \"work\"].value"}]}`,
			want: &UserChange{WorkEmail: ptr("")},
		},
		{
			name: "the addresses removed, without a value",
			body: `{"Operations":[{"op":"remove","path":"emails"}]}`,
			want: &UserChange{WorkEmail: ptr("")},
		},
		{
			name: "the addresses removed, then one added",
			body: `{"Operations":[
				{"op":"remove","path":"emails"},
				{"op":"add","path":"emails","value":[{"type":"work","value":"w@example.com"}]}]}`,
			want: &UserChange{WorkEmail: ptr("w@example.com")},
		},
		{
			name: "attributes not kept",
			body: `{"Operations":[
				{"op":"replace","path":"title","value":"Engineer"},
				{"op":"replace","path":"emails[type eq \"work\"].primary","value":true},
				{"op":"replace","path":"emails[type eq \"home\"].value","value":"h@example.org"},
				{"op":"replace","path":"name.middleName","value":"M"},
				{"op":"add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager","value":"m"},
				{"op":"add","path":"phoneNumbers[type eq \"work\"].value","value":"070-1740605"}]}`,
			want: &UserChange{},
		},
		{
			name: "a user name said as a list of one",
			body: `{"Operations":[{"op":"replace","path":"userName","value":["u@example.com"]}]}`,
			want: &UserChange{UserName: ptr("u@example.com")},
		},
		{name: "no operations", body: `{"Operations":[]}`, wantScimType: scim.ScimTypeInvalidSyntax},
		{name: "an unknown op", body: `{"Operations":[{"op":"move","path":"displayName","value":"x"}]}`, wantScimType: scim.ScimTypeInvalidSyntax},
		{name: "a remove without a path", body: `{"Operations":[{"op":"remove"}]}`, wantScimType: scim.ScimTypeNoTarget},
		{name: "a replace without a value", body: `{"Operations":[{"op":"replace","path":"emails"}]}`, wantScimType: scim.ScimTypeInvalidSyntax},
		{name: "an add without a value", body: `{"Operations":[{"op":"add","path":"name"}]}`, wantScimType: scim.ScimTypeInvalidSyntax},
		{name: "an add without a path or a value", body: `{"Operations":[{"op":"add"}]}`, wantScimType: scim.ScimTypeInvalidSyntax},
		{name: "a value without a path that is no object", body: `{"Operations":[{"op":"replace","value":"x"}]}`, wantScimType: scim.ScimTypeInvalidValue},
		{name: "the user name removed", body: `{"Operations":[{"op":"remove","path":"userName"}]}`, wantScimType: scim.ScimTypeInvalidValue},
		{name: "the user name emptied", body: `{"Operations":[{"op":"replace","path":"userName","value":""}]}`, wantScimType: scim.ScimTypeInvalidValue},
		{name: "active removed", body: `{"Operations":[{"op":"remove","path":"active"}]}`, wantScimType: scim.ScimTypeInvalidValue},
		{name: "active not a boolean", body: `{"Operations":[{"op":"replace","path":"active","value":"maybe"}]}`, wantScimType: scim.ScimTypeInvalidValue},
		{name: "a display name not a string", body: `{"Operations":[{"op":"replace","path":"displayName","value":5}]}`, wantScimType: scim.ScimTypeInvalidValue},
		{name: "the id", body: `{"Operations":[{"op":"replace","path":"id","value":"x"}]}`, wantScimType: scim.ScimTypeMutability},
		{name: "an address by value", body: `{"Operations":[{"op":"replace","path":"emails[value eq \"a@example.com\"].value","value":"b@example.com"}]}`, wantScimType: scim.ScimTypeInvalidPath},
		{name: "addresses' values unselected", body: `{"Operations":[{"op":"replace","path":"emails.value","value":"b@example.com"}]}`, wantScimType: scim.ScimTypeInvalidPath},
		{name: "a value filter of two", body: `{"Operations":[{"op":"replace","path":"emails[type eq \"work\" and primary eq true].value","value":"b@example.com"}]}`, wantScimType: scim.ScimTypeInvalidPath},
		{
			name: "an attribute not kept, by a value filter of two",
			body: `{"Operations":[{"op":"replace","path":"phoneNumbers[type eq \"work\" and primary eq true].value","value":"070-1740605"}]}`,
			want: &UserChange{},
		},
		{
			name: "an attribute not kept, removed by a filter not read",
			body: `{"Operations":[{"op":"remove","path":"addresses[type ne \"home\"]"}]}`,
			want: &UserChange{},
		},
		{
			name: "an attribute not kept beside one that is",
			body: `{"Operations":[
				{"op":"remove","path":"addresses[type ne \"home\"]"},
				{"op":"replace","path":"displayName","value":"Someone"}]}`,
			want: &UserChange{DisplayName: ptr("Someone")},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			change, err := User(request(t, testCase.body))
			if testCase.wantScimType != "" {
				scimError, ok := errors.AsType[*scim.Error](err)
				if !ok || scimError.Status != http.StatusBadRequest || scimError.ScimType != testCase.wantScimType {
					t.Fatalf("%s: got %v, want a %s refusal", testCase.name, err, testCase.wantScimType)
				}
				// A refusal is logged: it quotes no address the request named, not even in a path.
				if strings.Contains(err.Error(), "@example.com") {
					t.Fatalf("%s: the refusal quotes an address: %v", testCase.name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}
			if !reflect.DeepEqual(change, testCase.want) {
				t.Fatalf("%s: got %+v, want %+v", testCase.name, change, testCase.want)
			}
			if change.IsEmpty() != (*testCase.want == UserChange{}) {
				t.Fatalf("%s: IsEmpty is %v", testCase.name, change.IsEmpty())
			}
		})
	}
}

func TestGroup(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name         string
		body         string
		want         *GroupChange
		wantScimType string
	}{
		{
			name: "Entra's add of a member",
			body: `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Add","path":"members","value":[{"$ref":null,"value":"f648f8d5ea4e4cd38e9c"}]}]}`,
			want: &GroupChange{AddMembers: []string{"f648f8d5ea4e4cd38e9c"}, RemoveMembers: []string{}},
		},
		{
			name: "Entra's removal of a member",
			body: `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Remove","path":"members","value":[{"$ref":null,"value":"f648f8d5ea4e4cd38e9c"}]}]}`,
			want: &GroupChange{AddMembers: []string{}, RemoveMembers: []string{"f648f8d5ea4e4cd38e9c"}},
		},
		{
			name: "a removal by path, as Entra once removed",
			body: `{"Operations":[{"op":"Remove","path":"members[value eq \"Ab-1\"]"}]}`,
			want: &GroupChange{AddMembers: []string{}, RemoveMembers: []string{"Ab-1"}},
		},
		{
			name: "Entra's rename",
			body: `{"Operations":[{"op":"Replace","path":"displayName","value":"1879db59-3bdf-4490-ad68-ab880a269474updatedDisplayName"}]}`,
			want: &GroupChange{DisplayName: ptr("1879db59-3bdf-4490-ad68-ab880a269474updatedDisplayName"), AddMembers: []string{}, RemoveMembers: []string{}},
		},
		{
			name: "without a path, with the group's id",
			body: `{"Operations":[{"op":"replace","value":{"id":"g1","displayName":"New"}}]}`,
			want: &GroupChange{DisplayName: ptr("New"), AddMembers: []string{}, RemoveMembers: []string{}},
		},
		{
			name: "added, then removed",
			body: `{"Operations":[
				{"op":"add","path":"members","value":[{"value":"a"},{"value":"b"}]},
				{"op":"remove","path":"members","value":[{"value":"a"}]}]}`,
			want: &GroupChange{AddMembers: []string{"b"}, RemoveMembers: []string{"a"}},
		},
		{
			name: "removed, then added",
			body: `{"Operations":[
				{"op":"remove","path":"members","value":[{"value":"a"}]},
				{"op":"add","path":"members","value":[{"value":"a"}]}]}`,
			want: &GroupChange{AddMembers: []string{"a"}, RemoveMembers: []string{}},
		},
		{
			name: "everyone removed, then one added",
			body: `{"Operations":[
				{"op":"remove","path":"members"},
				{"op":"add","path":"members","value":[{"value":"c"}]}]}`,
			want: &GroupChange{ReplaceMembers: true, Members: []string{"c"}},
		},
		{
			name: "replaced, then one removed",
			body: `{"Operations":[
				{"op":"replace","path":"members","value":[{"value":"b"},{"value":"a"}]},
				{"op":"remove","path":"members","value":[{"value":"b"}]}]}`,
			want: &GroupChange{ReplaceMembers: true, Members: []string{"a"}},
		},
		{
			name: "an empty list removes no one",
			body: `{"Operations":[{"op":"remove","path":"members","value":[]}]}`,
			want: &GroupChange{AddMembers: []string{}, RemoveMembers: []string{}},
		},
		{
			name: "the external id removed",
			body: `{"Operations":[{"op":"remove","path":"externalId"}]}`,
			want: &GroupChange{ExternalId: ptr(""), AddMembers: []string{}, RemoveMembers: []string{}},
		},
		{name: "the display name removed", body: `{"Operations":[{"op":"remove","path":"displayName"}]}`, wantScimType: scim.ScimTypeInvalidValue},
		{name: "a member without a value", body: `{"Operations":[{"op":"add","path":"members","value":[{"display":"x"}]}]}`, wantScimType: scim.ScimTypeInvalidValue},
		{name: "an add by path", body: `{"Operations":[{"op":"add","path":"members[value eq \"a\"]","value":"a"}]}`, wantScimType: scim.ScimTypeInvalidPath},
		{name: "a replace of the members without a value", body: `{"Operations":[{"op":"replace","path":"members"}]}`, wantScimType: scim.ScimTypeInvalidSyntax},
		{name: "an add of members without a value", body: `{"Operations":[{"op":"add","path":"members"}]}`, wantScimType: scim.ScimTypeInvalidSyntax},
		{name: "a member removed by a path naming an address", body: `{"Operations":[{"op":"remove","path":"members[display eq \"a@example.com\"]"}]}`, wantScimType: scim.ScimTypeInvalidPath},
		{name: "a member's sub-attribute", body: `{"Operations":[{"op":"replace","path":"members.display","value":"x"}]}`, wantScimType: scim.ScimTypeInvalidPath},
		{name: "members selected by a filter not read", body: `{"Operations":[{"op":"remove","path":"members[type eq \"User\" and value eq \"a\"]"}]}`, wantScimType: scim.ScimTypeInvalidPath},
		{
			name: "an attribute not kept whose name begins as the members'",
			body: `{"Operations":[{"op":"replace","path":"membership","value":"x"},{"op":"replace","path":"membersCount","value":3}]}`,
			want: &GroupChange{AddMembers: []string{}, RemoveMembers: []string{}},
		},
		{
			name: "an attribute not kept whose name begins as the members', without a path",
			body: `{"Operations":[{"op":"replace","value":{"membership":"x","displayName":"New"}}]}`,
			want: &GroupChange{DisplayName: ptr("New"), AddMembers: []string{}, RemoveMembers: []string{}},
		},
		{
			name: "an attribute not kept, by a value filter of two",
			body: `{"Operations":[{"op":"remove","path":"owners[type eq \"User\" and value eq \"a\"]"}]}`,
			want: &GroupChange{AddMembers: []string{}, RemoveMembers: []string{}},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			change, err := Group(request(t, testCase.body))
			if testCase.wantScimType != "" {
				scimError, ok := errors.AsType[*scim.Error](err)
				if !ok || scimError.Status != http.StatusBadRequest || scimError.ScimType != testCase.wantScimType {
					t.Fatalf("%s: got %v, want a %s refusal", testCase.name, err, testCase.wantScimType)
				}
				// A refusal is logged: it quotes no address the request named, not even in a path.
				if strings.Contains(err.Error(), "@example.com") {
					t.Fatalf("%s: the refusal quotes an address: %v", testCase.name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}
			if !reflect.DeepEqual(change, testCase.want) {
				t.Fatalf("%s: got %+v, want %+v", testCase.name, change, testCase.want)
			}
		})
	}
}

func TestGroupChange_IsEmpty(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		change *GroupChange
		want   bool
	}{
		{name: "nil", change: nil, want: true},
		{name: "nothing", change: &GroupChange{AddMembers: []string{}}, want: true},
		{name: "everyone removed", change: &GroupChange{ReplaceMembers: true}, want: false},
		{name: "one added", change: &GroupChange{AddMembers: []string{"a"}}, want: false},
		{name: "renamed", change: &GroupChange{DisplayName: ptr("x")}, want: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if got := testCase.change.IsEmpty(); got != testCase.want {
				t.Fatalf("%s: got %v, want %v", testCase.name, got, testCase.want)
			}
		})
	}
}
