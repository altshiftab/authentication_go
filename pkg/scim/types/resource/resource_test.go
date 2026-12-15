package resource

import (
	"encoding/json/v2"
	"errors"
	"net/url"
	"reflect"
	"testing"

	"github.com/altshiftab/authentication_go/pkg/scim"
	"github.com/altshiftab/authentication_go/pkg/scim/projection"
)

func ptr[T any](value T) *T {
	return &value
}

// Entra's create of a user, with the attributes of its default mapping.
const entraUser = `{
	"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
	"externalId": "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef",
	"userName": "Test_User_ab6490ee-1e48-479e-a20b-2d77186b5dd1",
	"active": true,
	"emails": [{"primary": true, "type": "work", "value": "Test_User_fd0ea19b@example.com"}],
	"meta": {"resourceType": "User"},
	"name": {"formatted": "givenName familyName", "familyName": "familyName", "givenName": "givenName"},
	"roles": [],
	"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "x"}
}`

func TestUnmarshal(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		body    string
		want    *User
		wantErr bool
	}{
		{
			name: "Entra's user, with attributes not kept",
			body: entraUser,
			want: &User{
				Schemas:    []string{scim.SchemaUser, scim.SchemaEnterpriseUser},
				ExternalId: "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef",
				UserName:   "Test_User_ab6490ee-1e48-479e-a20b-2d77186b5dd1",
				Active:     ptr(true),
				Emails:     []*Email{{Primary: true, Type: "work", Value: "Test_User_fd0ea19b@example.com"}},
				Meta:       &Meta{ResourceType: "User"},
				Name:       &Name{Formatted: "givenName familyName", FamilyName: "familyName", GivenName: "givenName"},
			},
		},
		{
			name: "names without regard to case",
			body: `{"USERNAME": "u", "Active": false, "DisplayName": "D"}`,
			want: &User{UserName: "u", Active: ptr(false), DisplayName: "D"},
		},
		{name: "not JSON", body: `{"userName": `, wantErr: true},
		{name: "of another shape", body: `{"userName": 5}`, wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			var user User
			err := Unmarshal([]byte(testCase.body), &user)
			if testCase.wantErr {
				scimError, ok := errors.AsType[*scim.Error](err)
				if !ok || scimError.ScimType != scim.ScimTypeInvalidSyntax {
					t.Fatalf("%s: got %v, want an invalidSyntax refusal", testCase.name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}
			if !reflect.DeepEqual(&user, testCase.want) {
				t.Fatalf("%s: got %+v, want %+v", testCase.name, &user, testCase.want)
			}
		})
	}
}

func TestUser_WorkEmail(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		user *User
		want string
	}{
		{name: "nil", user: nil, want: ""},
		{name: "none", user: &User{}, want: ""},
		{name: "the work one among others", user: &User{Emails: []*Email{nil, {Type: "home", Value: "h@example.org"}, {Type: "WORK", Value: "w@example.com"}}}, want: "w@example.com"},
		{name: "only another", user: &User{Emails: []*Email{{Type: "home", Value: "h@example.org", Primary: true}}}, want: ""},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if got := testCase.user.WorkEmail(); got != testCase.want {
				t.Fatalf("%s: got %q, want %q", testCase.name, got, testCase.want)
			}
		})
	}
}

func TestUser_IsActive(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		user *User
		want bool
	}{
		{name: "not said", user: &User{}, want: true},
		{name: "active", user: &User{Active: ptr(true)}, want: true},
		{name: "inactive", user: &User{Active: ptr(false)}, want: false},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if got := testCase.user.IsActive(); got != testCase.want {
				t.Fatalf("%s: got %v, want %v", testCase.name, got, testCase.want)
			}
		})
	}
}

func TestProject(t *testing.T) {
	t.Parallel()

	user := &User{
		Schemas:     []string{scim.SchemaUser},
		Id:          "u1",
		ExternalId:  "e1",
		UserName:    "u",
		Name:        &Name{GivenName: "G"},
		DisplayName: "D",
		Active:      ptr(false),
		Emails:      []*Email{{Type: "work", Value: "w@example.com"}},
		Meta:        &Meta{ResourceType: "User"},
	}
	group := &Group{
		Schemas:     []string{scim.SchemaGroup},
		Id:          "g1",
		ExternalId:  "e1",
		DisplayName: "D",
		Members:     []*Member{{Value: "u1"}},
		Meta:        &Meta{ResourceType: "Group"},
	}

	testCases := []struct {
		name  string
		query string
		value any
		want  string
	}{
		{name: "a user whole", query: "", value: user, want: `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"u1","externalId":"e1","userName":"u","name":{"givenName":"G"},"displayName":"D","active":false,"emails":[{"value":"w@example.com","type":"work"}],"meta":{"resourceType":"User"}}`},
		{name: "a user's name alone", query: "attributes=userName", value: user, want: `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"u1","userName":"u"}`},
		{name: "a group without members", query: "excludedAttributes=members", value: group, want: `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"g1","externalId":"e1","displayName":"D","meta":{"resourceType":"Group"}}`},
		{name: "a group whole", query: "", value: group, want: `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"id":"g1","externalId":"e1","displayName":"D","members":[{"value":"u1"}],"meta":{"resourceType":"Group"}}`},
		{name: "a group with no members has an empty list", query: "", value: &Group{Id: "g2", Members: []*Member{}}, want: `{"id":"g2","members":[]}`},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			query, err := url.ParseQuery(testCase.query)
			if err != nil {
				t.Fatalf("%s: parse query: %v", testCase.name, err)
			}

			var projected any
			switch value := testCase.value.(type) {
			case *User:
				projected = value.Project(projection.Parse(query, scim.SchemaUser))
			case *Group:
				projected = value.Project(projection.Parse(query, scim.SchemaGroup))
			}

			data, err := json.Marshal(projected)
			if err != nil {
				t.Fatalf("%s: marshal: %v", testCase.name, err)
			}
			if string(data) != testCase.want {
				t.Fatalf("%s: got %s, want %s", testCase.name, data, testCase.want)
			}
		})
	}
}
