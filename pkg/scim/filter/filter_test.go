package filter

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/altshiftab/authentication_go/pkg/scim"
)

var testPaths = map[string]*Attribute{
	"username":                     {Name: "userName", Type: TypeString},
	"externalid":                   {Name: "externalId", Type: TypeString},
	"active":                       {Name: "active", Type: TypeBoolean},
	`emails[type eq "work"].value`: {Name: "emails.value", Type: TypeString},
	"displayname":                  {Name: "displayName", Type: TypeString},
}

func TestParse(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name   string
		filter string
		want   []*Condition
		// wantErr is whether the filter is refused, as invalidFilter.
		wantErr bool
	}{
		{
			name:   "Entra's lookup before a create",
			filter: `userName eq "Test_User_dfeef4c5-5681-4387-b016-bdf221e82081"`,
			want:   []*Condition{{Attribute: "userName", Value: "Test_User_dfeef4c5-5681-4387-b016-bdf221e82081"}},
		},
		{
			name:   "a group by name",
			filter: `displayName eq "Group1DisplayName"`,
			want:   []*Condition{{Attribute: "displayName", Value: "Group1DisplayName"}},
		},
		{
			name:   "the work address",
			filter: `emails[type eq "work"].value eq "a@example.com"`,
			want:   []*Condition{{Attribute: "emails.value", Value: "a@example.com"}},
		},
		{
			name:   "the work address, written otherwise",
			filter: `Emails[Type EQ "Work"].Value Eq "a@example.com"`,
			want:   []*Condition{{Attribute: "emails.value", Value: "a@example.com"}},
		},
		{
			name:   "names and operators without regard to case",
			filter: `USERNAME EQ "x"`,
			want:   []*Condition{{Attribute: "userName", Value: "x"}},
		},
		{
			name:   "prefixed with the schema",
			filter: `urn:ietf:params:scim:schemas:core:2.0:User:userName eq "x"`,
			want:   []*Condition{{Attribute: "userName", Value: "x"}},
		},
		{
			name:   "joined by and",
			filter: `externalId eq "e1" and active eq true`,
			want:   []*Condition{{Attribute: "externalId", Value: "e1"}, {Attribute: "active", Value: true}},
		},
		{
			name:   "a boolean said as a string",
			filter: `active eq "False"`,
			want:   []*Condition{{Attribute: "active", Value: false}},
		},
		{
			name:   "escapes in a string",
			filter: `userName eq "a\"b\\cé"`,
			want:   []*Condition{{Attribute: "userName", Value: "a\"b\\cé"}},
		},
		{
			name:   "spaces around",
			filter: `  userName   eq   "x"  `,
			want:   []*Condition{{Attribute: "userName", Value: "x"}},
		},
		{name: "or", filter: `userName eq "a" or userName eq "b"`, wantErr: true},
		{name: "another operator", filter: `userName co "a"`, wantErr: true},
		{name: "presence", filter: `userName pr`, wantErr: true},
		{name: "not", filter: `not (userName eq "a")`, wantErr: true},
		{name: "grouping", filter: `(userName eq "a")`, wantErr: true},
		{name: "an attribute not filtered on", filter: `title eq "a"`, wantErr: true},
		{name: "another value filter", filter: `emails[type eq "home"].value eq "a@example.com"`, wantErr: true},
		{name: "a value filter of two comparisons", filter: `emails[type eq "work" and primary eq true].value eq "a"`, wantErr: true},
		{name: "a string not closed", filter: `userName eq "a`, wantErr: true},
		{name: "a bracket not closed", filter: `emails[type eq "work".value eq "a"`, wantErr: true},
		{name: "a number", filter: `userName eq 5`, wantErr: true},
		{name: "null", filter: `userName eq null`, wantErr: true},
		{name: "a string for a boolean", filter: `active eq "yes"`, wantErr: true},
		{name: "a boolean for a string", filter: `userName eq true`, wantErr: true},
		{name: "no value", filter: `userName eq`, wantErr: true},
		{name: "a trailing and", filter: `userName eq "a" and`, wantErr: true},
		{name: "two comparisons unjoined", filter: `userName eq "a" userName eq "b"`, wantErr: true},
		{name: "empty", filter: ` `, wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			conditions, err := Parse(testCase.filter, scim.SchemaUser, testPaths)
			if testCase.wantErr {
				scimError, ok := errors.AsType[*scim.Error](err)
				if !ok || scimError.Status != http.StatusBadRequest || scimError.ScimType != scim.ScimTypeInvalidFilter {
					t.Fatalf("%s: got %v, want an invalidFilter refusal", testCase.name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", testCase.name, err)
			}
			if !reflect.DeepEqual(conditions, testCase.want) {
				t.Fatalf("%s: got %+v, want %+v", testCase.name, conditions, testCase.want)
			}
		})
	}
}

func TestParse_Limits(t *testing.T) {
	t.Parallel()

	long := `userName eq "` + string(make([]byte, maxLength)) + `"`
	many := `userName eq "a"` + strings.Repeat(` and userName eq "a"`, maxConditions)

	testCases := []struct {
		name   string
		filter string
	}{
		{name: "too long", filter: long},
		{name: "too many comparisons", filter: many},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if _, err := Parse(testCase.filter, scim.SchemaUser, testPaths); err == nil {
				t.Fatalf("%s: expected a refusal", testCase.name)
			}
		})
	}
}

func TestCanonicalPath(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name    string
		path    string
		want    string
		wantErr bool
	}{
		{name: "a plain name", path: "userName", want: "username"},
		{name: "a sub-attribute", path: "name.givenName", want: "name.givenname"},
		{name: "the schema's prefix", path: "urn:ietf:params:scim:schemas:core:2.0:User:displayName", want: "displayname"},
		{name: "a value filter", path: `emails[type eq "work"].value`, want: `emails[type eq "work"].value`},
		{name: "a value filter, spaced and cased", path: `emails[ Type  eq "WORK" ]`, want: `emails[type eq "work"]`},
		{name: "a member by id", path: `members[value eq "ABC"]`, want: `members[value eq "abc"]`},
		// Characters whose lowercase is longer or shorter in UTF-8: the brackets are found where they
		// are in the path as written.
		{name: "a value lowercased longer", path: `emails[type eq "ȺȺ"]`, want: `emails[type eq "ⱥⱥ"]`},
		{name: "a value lowercased longer, then a sub-attribute", path: `emails[type eq "ȺȺȺ"].Value`, want: `emails[type eq "ⱥⱥⱥ"].value`},
		{name: "a value lowercased shorter", path: "emails[type eq \"\u212a\u212a\"].value", want: `emails[type eq "kk"].value`},
		{name: "an attribute lowercased longer", path: `Ⱥ[type eq "x"].Ⱥ`, want: `ⱥ[type eq "x"].ⱥ`},
		{name: "a value filter of two", path: `emails[type eq "work" and primary eq true]`, wantErr: true},
		{name: "a value filter of another operator", path: `emails[type ne "work"]`, wantErr: true},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := CanonicalPath(testCase.path, scim.SchemaUser)
			if testCase.wantErr {
				if err == nil {
					t.Fatalf("%s: got %q, want an error", testCase.name, got)
				}
				return
			}
			if err != nil || got != testCase.want {
				t.Fatalf("%s: got %q, %v, want %q", testCase.name, got, err, testCase.want)
			}
		})
	}
}

// A refusal quotes the path without its value filter's comparison, which may be an address.
func TestDescribePath(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name string
		path string
		want string
	}{
		{name: "no value filter", path: "name.givenName", want: "name.givenName"},
		{name: "a value filter", path: `emails[value eq "someone@example.com"]`, want: "emails[…]"},
		{name: "a value filter, then a sub-attribute", path: `emails[value eq "someone@example.com"].type`, want: "emails[…].type"},
		{name: "a bracket not closed", path: `emails[value eq "someone@example.com"`, want: "emails[…]"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			if got := DescribePath(testCase.path); got != testCase.want {
				t.Fatalf("%s: got %q, want %q", testCase.name, got, testCase.want)
			}
		})
	}
}

// The refusals of a filter or a path never carry what a value filter compares with.
func TestRefusalsLeaveOutTheValueFilter(t *testing.T) {
	t.Parallel()

	const address = "someone@example.com"

	testCases := []struct {
		name string
		do   func() error
	}{
		{
			name: "an attribute not filtered on",
			do: func() error {
				_, err := Parse(`emails[value eq "`+address+`"].type eq "work"`, scim.SchemaUser, testPaths)
				return err
			},
		},
		{
			name: "no operator",
			do: func() error {
				_, err := Parse(`emails[type eq "work"].value`, scim.SchemaUser, map[string]*Attribute{
					`emails[type eq "work"].value`: {Name: "emails.value", Type: TypeString},
				})
				return err
			},
		},
		{
			name: "a value filter of two",
			do: func() error {
				_, err := CanonicalPath(`emails[value eq "`+address+`" and type eq "work"]`, scim.SchemaUser)
				return err
			},
		},
		{
			name: "a value filter of another operator",
			do: func() error {
				_, err := CanonicalPath(`emails[value ne "`+address+`"]`, scim.SchemaUser)
				return err
			},
		},
		{
			name: "a bracket not closed",
			do: func() error {
				_, err := CanonicalPath(`emails]value eq "`+address+`"[`, scim.SchemaUser)
				return err
			},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			err := testCase.do()
			if err == nil {
				t.Fatalf("%s: expected a refusal", testCase.name)
			}
			if strings.Contains(err.Error(), address) {
				t.Fatalf("%s: the refusal quotes the address: %v", testCase.name, err)
			}
		})
	}
}
