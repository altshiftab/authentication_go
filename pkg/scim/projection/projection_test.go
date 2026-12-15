package projection

import (
	"net/url"
	"testing"

	"github.com/altshiftab/authentication_go/pkg/scim"
)

func TestProjection_Includes(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		query    string
		included []string
		excluded []string
	}{
		{name: "nothing asked", query: "", included: []string{"id", "schemas", "members", "userName", "meta"}},
		{name: "members excluded, as Entra asks", query: "excludedAttributes=members", included: []string{"id", "displayName", "meta"}, excluded: []string{"members", "MEMBERS"}},
		{name: "attributes asked", query: "attributes=userName,emails", included: []string{"id", "schemas", "userName", "emails"}, excluded: []string{"name", "meta", "active"}},
		{name: "a sub-attribute asked brings its attribute", query: "attributes=name.givenName", included: []string{"name", "id"}, excluded: []string{"userName"}},
		{name: "a sub-attribute excluded excludes nothing", query: "excludedAttributes=name.givenName", included: []string{"name"}},
		{name: "names prefixed by the schema", query: "attributes=" + url.QueryEscape(scim.SchemaUser+":userName"), included: []string{"userName"}, excluded: []string{"emails"}},
		{name: "attributes wins over excluded", query: "attributes=members&excludedAttributes=members", included: []string{"members"}, excluded: []string{"displayName"}},
		{name: "id and schemas cannot be excluded", query: "excludedAttributes=id,schemas", included: []string{"id", "schemas"}},
		{name: "spaces and empty names", query: "attributes=" + url.QueryEscape(" userName , ,"), included: []string{"userName"}, excluded: []string{"emails"}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			query, err := url.ParseQuery(testCase.query)
			if err != nil {
				t.Fatalf("%s: parse query: %v", testCase.name, err)
			}
			projection := Parse(query, scim.SchemaUser)

			for _, attribute := range testCase.included {
				if !projection.Includes(attribute) {
					t.Errorf("%s: %q not included", testCase.name, attribute)
				}
			}
			for _, attribute := range testCase.excluded {
				if projection.Includes(attribute) {
					t.Errorf("%s: %q included", testCase.name, attribute)
				}
			}
		})
	}
}

func TestParse_Nil(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name  string
		query url.Values
	}{
		{name: "no query", query: nil},
		{name: "neither parameter", query: url.Values{"filter": {"x"}}},
		{name: "empty parameters", query: url.Values{"attributes": {""}, "excludedAttributes": {" "}}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if projection := Parse(testCase.query, scim.SchemaUser); projection != nil {
				t.Fatalf("%s: got %+v, want nil", testCase.name, projection)
			}
		})
	}
}
