package problem_detail_endpoint

import (
	"bytes"
	"fmt"
	"html/template"

	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/http/mux/types/response_error"
	altshiftHttpTypes "github.com/altshiftab/utils_go/pkg/http/types"
	"github.com/altshiftab/utils_go/pkg/http/types/problem_detail"
	altshiftHttpUtils "github.com/altshiftab/utils_go/pkg/http/utils"
)

// DefaultBackLabel is the default text for the back-to-sign-in control.
const DefaultBackLabel = "Back to sign in"

const applicationType = "application"

// htmlMediaRanges lists text/html last so wildcard (*/*) and explicit
// application/problem+json clients still receive a serialized problem document,
// while browsers (which list text/html explicitly and at the highest priority)
// receive HTML.
var htmlMediaRanges = []*altshiftHttpTypes.ServerMediaRange{
	{Type: applicationType, Subtype: "problem+json"},
	{Type: applicationType, Subtype: "json"},
	{Type: applicationType, Subtype: "problem+xml"},
	{Type: applicationType, Subtype: "xml"},
	{Type: "text", Subtype: "plain"},
	{Type: "text", Subtype: "html"},
}

var problemHtmlTemplate = template.Must(template.New("problem").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
</head>
<body>
<main>
<h1>{{.Title}}</h1>
{{if .Detail}}<p>{{.Detail}}</p>{{end}}
{{if .BackUrl}}<p><a href="{{.BackUrl}}">{{.BackLabel}}</a></p>{{end}}
</main>
</body>
</html>
`))

// PageData is what a page rendering a problem is executed with: the problem's title and detail, and
// where the link back leads and what it says, BackUrl empty for none.
type PageData struct {
	Title     string
	Detail    string
	BackUrl   string
	BackLabel string
}

// HtmlConverter returns a ProblemDetailConverter that renders an HTML page with a
// link back to backUrl when the client negotiates text/html (i.e. a browser),
// and otherwise serializes the problem detail as problem+json / problem+xml /
// text/plain via the default converter. An empty label uses DefaultBackLabel; an
// empty backUrl omits the link.
//
// Wire it onto a problem endpoint with
// problem_detail_endpoint_config.WithProblemDetailConverter.
func HtmlConverter(backUrl, label string) response_error.ProblemDetailConverterFunction {
	return PageConverter(problemHtmlTemplate, backUrl, label)
}

// PageConverter is HtmlConverter rendering page instead of its own bare one: a service's styled
// document, executed with PageData. What it is given is executed as it is, so an html/template is
// what escapes the problem's text into it, and a page that cannot be executed is a server error
// rather than a half-written document. A nil page is HtmlConverter's.
func PageConverter(page *template.Template, backUrl, label string) response_error.ProblemDetailConverterFunction {
	if page == nil {
		page = problemHtmlTemplate
	}
	if label == "" {
		label = DefaultBackLabel
	}

	return func(detail *problem_detail.Detail, negotiation *altshiftHttpTypes.ContentNegotiation) ([]byte, string, error) {
		if detail == nil {
			return nil, "", nil
		}

		if negotiation != nil && negotiation.Accept != nil {
			match := altshiftHttpUtils.GetMatchingAccept(negotiation.Accept.GetPriorityOrderedEncodings(), htmlMediaRanges)
			if match != nil && match.GetFullType(true) == "text/html" {
				data := PageData{Title: detail.Title, Detail: detail.Detail, BackUrl: backUrl, BackLabel: label}

				var buffer bytes.Buffer
				if err := page.Execute(&buffer, data); err != nil {
					return nil, "", altshiftErrors.NewWithTrace(fmt.Errorf("problem page execute: %w", err), page.Name())
				}

				return buffer.Bytes(), "text/html; charset=utf-8", nil
			}
		}

		return response_error.ConvertProblemDetail(detail, negotiation)
	}
}
