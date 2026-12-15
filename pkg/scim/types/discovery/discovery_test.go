package discovery

import (
	"encoding/json/v2"
	"strings"
	"testing"
)

// The documents are written with their booleans, false as much as true, which a client reads as said
// rather than as defaults.
func TestDocuments(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name     string
		document any
		contains []string
	}{
		{name: "the configuration", document: NewServiceProviderConfig(200), contains: []string{`"patch":{"supported":true}`, `"bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0}`, `"filter":{"supported":true,"maxResults":200}`, `"type":"oauthbearertoken"`}},
		{name: "the user resource type", document: UserResourceType(), contains: []string{`"endpoint":"/Users"`, `"schema":"urn:ietf:params:scim:schemas:core:2.0:User"`}},
		{name: "the group resource type", document: GroupResourceType(), contains: []string{`"endpoint":"/Groups"`}},
		{name: "the user schema", document: UserSchema(), contains: []string{`"name":"userName"`, `"required":true`, `"uniqueness":"server"`, `"multiValued":false`, `"canonicalValues":["work"]`}},
		{name: "the group schema", document: GroupSchema(), contains: []string{`"name":"members"`, `"multiValued":true`, `"referenceTypes":["User"]`}},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			data, err := json.Marshal(testCase.document)
			if err != nil {
				t.Fatalf("%s: marshal: %v", testCase.name, err)
			}
			for _, want := range testCase.contains {
				if !strings.Contains(string(data), want) {
					t.Errorf("%s: %s does not contain %s", testCase.name, data, want)
				}
			}
		})
	}
}
