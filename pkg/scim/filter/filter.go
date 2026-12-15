// Package filter reads the filter of a SCIM query (RFC 7644 Section 3.4.2.2), of the part of its
// grammar an identity provider uses to find a resource before it creates one: comparisons with "eq",
// joined by "and". Entra ID sends nothing else. Any other operator, "or", "not" and grouping are
// refused as invalidFilter rather than read wrongly.
package filter

import (
	"encoding/json/v2"
	"fmt"
	"strings"

	"github.com/altshiftab/authentication_go/pkg/scim"
)

// Type is the type of an attribute's value, which a condition's value must be.
type Type int

const (
	TypeString Type = iota
	TypeBoolean
)

// Attribute is an attribute a filter may name: Name is what a condition on it carries, and Type
// what its value is.
type Attribute struct {
	Name string
	Type Type
}

// Condition is one comparison of a filter: the attribute equal to the value, a string or a bool as
// the attribute's type has it.
type Condition struct {
	Attribute string
	Value     any
}

// maxLength is the longest filter read; one longer is no lookup an identity provider makes.
const maxLength = 4096

// maxConditions is the most comparisons a filter is read with.
const maxConditions = 16

// Parse reads the filter. paths are the paths a filter may name, lowercased and without the schema's
// URN, with each comparison of a value filter written `<attribute> eq <JSON value>`: for instance
// `emails[type eq "work"].value`. A path a filter names is read without regard to case, as attribute
// names are (RFC 7643 Section 2.1), and with schemaUrn as an optional prefix.
func Parse(filter string, schemaUrn string, paths map[string]*Attribute) ([]*Condition, error) {
	if len(filter) > maxLength {
		return nil, invalid("The filter is too long.")
	}

	p := &parser{input: filter}
	var conditions []*Condition
	for {
		condition, err := p.condition(schemaUrn, paths)
		if err != nil {
			return nil, err
		}
		conditions = append(conditions, condition)
		if len(conditions) > maxConditions {
			return nil, invalid("The filter has too many comparisons.")
		}

		p.skipSpaces()
		if p.done() {
			return conditions, nil
		}

		word := p.word()
		switch strings.ToLower(word) {
		case "and":
		case "or":
			return nil, invalid(`"or" is not supported; only comparisons joined by "and" are.`)
		default:
			return nil, invalid(fmt.Sprintf("Expected \"and\" at %d, found %q.", p.position, word))
		}
	}
}

func invalid(detail string) error {
	return scim.BadRequest(scim.ScimTypeInvalidFilter, detail)
}

type parser struct {
	input    string
	position int
}

func (p *parser) done() bool {
	return p.position >= len(p.input)
}

func (p *parser) skipSpaces() {
	for !p.done() && p.input[p.position] == ' ' {
		p.position++
	}
}

// word is the run of letters at the position.
func (p *parser) word() string {
	start := p.position
	for !p.done() && isLetter(p.input[p.position]) {
		p.position++
	}

	return p.input[start:p.position]
}

func isLetter(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// isPathByte is whether c may be part of an attribute path outside brackets: an attribute name's
// characters, and those of a schema URN that prefixes one.
func isPathByte(c byte) bool {
	return isLetter(c) || ('0' <= c && c <= '9') || c == '-' || c == '_' || c == '$' || c == ':' || c == '.'
}

// condition reads `<path> eq <value>`.
func (p *parser) condition(schemaUrn string, paths map[string]*Attribute) (*Condition, error) {
	p.skipSpaces()
	if p.done() {
		return nil, invalid("The filter is empty, or ends where a comparison was expected.")
	}
	if c := p.input[p.position]; c == '(' {
		return nil, invalid("Grouping is not supported.")
	}

	rawPath, err := p.path()
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(rawPath, "not") {
		return nil, invalid(`"not" is not supported.`)
	}

	path, err := CanonicalPath(rawPath, schemaUrn)
	if err != nil {
		return nil, err
	}

	attribute, ok := paths[path]
	if !ok || attribute == nil {
		return nil, invalid(fmt.Sprintf("%q cannot be filtered on.", DescribePath(rawPath)))
	}

	p.skipSpaces()
	operator := p.word()
	if !strings.EqualFold(operator, "eq") {
		if operator == "" {
			return nil, invalid(fmt.Sprintf("Expected an operator after %q.", DescribePath(rawPath)))
		}
		return nil, invalid(fmt.Sprintf("The operator %q is not supported; only \"eq\" is.", operator))
	}

	p.skipSpaces()
	value, err := p.value()
	if err != nil {
		return nil, err
	}

	switch attribute.Type {
	case TypeBoolean:
		switch typed := value.(type) {
		case bool:
			return &Condition{Attribute: attribute.Name, Value: typed}, nil
		case string:
			// Said as a string by a client that says booleans so, as Entra once did.
			if strings.EqualFold(typed, "true") || strings.EqualFold(typed, "false") {
				return &Condition{Attribute: attribute.Name, Value: strings.EqualFold(typed, "true")}, nil
			}
		}
		return nil, invalid(fmt.Sprintf("%q is compared with true or false.", DescribePath(rawPath)))
	default:
		typed, ok := value.(string)
		if !ok {
			return nil, invalid(fmt.Sprintf("%q is compared with a string.", DescribePath(rawPath)))
		}
		return &Condition{Attribute: attribute.Name, Value: typed}, nil
	}
}

// path reads an attribute path: a name, perhaps prefixed by a URN, perhaps with a value filter in
// brackets and a sub-attribute after it.
func (p *parser) path() (string, error) {
	start := p.position
	for !p.done() && isPathByte(p.input[p.position]) {
		p.position++
	}

	if !p.done() && p.input[p.position] == '[' {
		if err := p.skipBrackets(); err != nil {
			return "", err
		}
		for !p.done() && isPathByte(p.input[p.position]) {
			p.position++
		}
	}

	if p.position == start {
		return "", invalid(fmt.Sprintf("Expected an attribute at %d.", start))
	}

	return p.input[start:p.position], nil
}

// skipBrackets moves past a value filter in brackets, the brackets included, reading the strings in
// it as strings.
func (p *parser) skipBrackets() error {
	start := p.position
	p.position++ // [
	for !p.done() {
		switch p.input[p.position] {
		case ']':
			p.position++
			return nil
		case '"':
			if _, err := p.stringValue(); err != nil {
				return err
			}
			continue
		case '[':
			return invalid("A value filter cannot hold another.")
		}
		p.position++
	}

	return invalid(fmt.Sprintf("The bracket at %d is not closed.", start))
}

// value reads a comparison's value: a JSON string, true, false or null. A number compares with
// nothing filterable here.
func (p *parser) value() (any, error) {
	if p.done() {
		return nil, invalid("Expected a value at the end of the filter.")
	}

	if p.input[p.position] == '"' {
		return p.stringValue()
	}

	start := p.position
	word := p.word()
	switch strings.ToLower(word) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, invalid("Comparing with null is not supported.")
	}

	return nil, invalid(fmt.Sprintf("Expected a string, true or false at %d.", start))
}

// stringValue reads the JSON string at the position.
func (p *parser) stringValue() (string, error) {
	start := p.position
	p.position++ // "
	for !p.done() {
		switch p.input[p.position] {
		case '\\':
			p.position += 2
			continue
		case '"':
			p.position++
			var value string
			if err := json.Unmarshal([]byte(p.input[start:p.position]), &value); err != nil {
				return "", fmt.Errorf("%w: %w", invalid(fmt.Sprintf("The string at %d is not valid.", start)), err)
			}
			return value, nil
		}
		p.position++
	}

	return "", invalid(fmt.Sprintf("The string at %d is not closed.", start))
}

// CanonicalPath is a path as Parse's paths are written: lowercased, without the schema's URN, and
// with a value filter's comparison in the one form, `<attribute> eq <JSON value>`. A value filter of
// more than one comparison is refused, as invalidFilter.
func CanonicalPath(rawPath string, schemaUrn string) (string, error) {
	if prefix := schemaUrn + ":"; len(rawPath) > len(prefix) && strings.EqualFold(rawPath[:len(prefix)], prefix) {
		rawPath = rawPath[len(prefix):]
	}

	// The brackets are found in the path as written: lowercasing changes the length of some
	// characters, so an offset in the lowercased path is not one in rawPath.
	open := strings.IndexByte(rawPath, '[')
	if open < 0 {
		return strings.ToLower(rawPath), nil
	}

	closing := strings.LastIndexByte(rawPath, ']')
	if closing < open {
		return "", invalid(fmt.Sprintf("%q is not a valid path.", DescribePath(rawPath)))
	}

	// The value filter, read as a filter of its own over the attribute's sub-attributes, which here
	// are compared with strings and booleans alike. Its value is lowercased with the rest, as the
	// values a value filter selects by are canonical values compared without regard to case.
	inner := &parser{input: rawPath[open+1 : closing]}
	inner.skipSpaces()
	start := inner.position
	for !inner.done() && isPathByte(inner.input[inner.position]) {
		inner.position++
	}
	subAttribute := strings.ToLower(inner.input[start:inner.position])
	inner.skipSpaces()
	if !strings.EqualFold(inner.word(), "eq") || subAttribute == "" {
		return "", invalid(fmt.Sprintf("The value filter of %q is not supported; only one comparison with \"eq\" is.", DescribePath(rawPath)))
	}
	inner.skipSpaces()
	value, err := inner.value()
	if err != nil {
		return "", err
	}
	inner.skipSpaces()
	if !inner.done() {
		return "", invalid(fmt.Sprintf("The value filter of %q is not supported; only one comparison with \"eq\" is.", DescribePath(rawPath)))
	}

	encodedValue, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("json marshal (value filter value): %w", err)
	}

	return strings.ToLower(rawPath[:open]) + "[" + subAttribute + " eq " + strings.ToLower(string(encodedValue)) + "]" +
		strings.ToLower(rawPath[closing+1:]), nil
}

// DescribePath is a path as a refusal quotes it: with a value filter's comparison left out, since
// what it compares with may be the person's, such as an address, and a refusal is logged.
func DescribePath(rawPath string) string {
	open := strings.IndexAny(rawPath, "[]")
	if open < 0 {
		return rawPath
	}

	closing := strings.LastIndexByte(rawPath, ']')
	if closing <= open {
		return rawPath[:open] + "[…]"
	}

	return rawPath[:open] + "[…]" + rawPath[closing+1:]
}
