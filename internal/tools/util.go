package tools

import (
	"path"
	"regexp"
)

// regexpQuote escapes regexp metacharacters in a literal string.
func regexpQuote(s string) string { return regexp.QuoteMeta(s) }

// baseName returns the final element of a slash path.
func baseName(p string) string { return path.Base(p) }
