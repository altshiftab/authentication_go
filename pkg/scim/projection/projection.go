// Package projection is which of a resource's attributes a response carries, as the attributes and
// excludedAttributes query parameters of RFC 7644 Section 3.4.2.5 ask.
//
// It works on top-level attributes: a sub-attribute asked for ("name.givenName") brings its whole
// attribute, and one excluded excludes nothing, since a resource here has nothing worth leaving out
// below the top level. id and schemas are always carried, as the RFC requires.
package projection

import (
	"net/url"
	"strings"
)

// Projection is which attributes a response carries. The nil Projection carries all of them.
type Projection struct {
	attributes map[string]bool
	excluded   map[string]bool
}

// Parse is the projection the query asks for, of a resource of the schema, whose URN may prefix the
// attribute names. attributes wins where both are given, as the RFC has it.
func Parse(query url.Values, schemaUrn string) *Projection {
	if query == nil {
		return nil
	}

	attributes := names(query.Get("attributes"), schemaUrn, true)
	excluded := names(query.Get("excludedAttributes"), schemaUrn, false)
	if len(attributes) == 0 && len(excluded) == 0 {
		return nil
	}
	if len(attributes) > 0 {
		excluded = nil
	}

	return &Projection{attributes: attributes, excluded: excluded}
}

// names are the top-level attribute names of a comma-separated list, lowercased. A sub-attribute
// counts as its attribute where withParents says so, and is left out otherwise.
func names(list string, schemaUrn string, withParents bool) map[string]bool {
	if strings.TrimSpace(list) == "" {
		return nil
	}

	prefix := strings.ToLower(schemaUrn) + ":"
	result := make(map[string]bool)
	for name := range strings.SplitSeq(list, ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		name = strings.TrimPrefix(name, prefix)
		if name == "" {
			continue
		}

		if parent, _, isSub := strings.Cut(name, "."); isSub {
			if !withParents {
				continue
			}
			name = parent
		}

		result[name] = true
	}

	return result
}

// Includes is whether the response carries the attribute.
func (projection *Projection) Includes(attribute string) bool {
	if projection == nil {
		return true
	}

	attribute = strings.ToLower(attribute)
	switch attribute {
	case "id", "schemas":
		return true
	}

	if len(projection.attributes) > 0 {
		return projection.attributes[attribute]
	}

	return !projection.excluded[attribute]
}
