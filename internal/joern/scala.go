// Package joern integrates Joern (https://joern.io) as the prajnaeye-wbs code
// analysis backend. It manages a local Joern CPGQL server process, builds and
// caches Code Property Graphs (CPG), executes structured CPGQL queries and
// exposes objective evidence about symbols, call graphs and data flow.
package joern

import (
	"fmt"
	"strconv"
	"strings"
)

// helperObject is injected once into a Joern server REPL session. It provides
// small JSON-building helpers so query results can be transported out of the
// JVM as structured JSON without depending on extra libraries.
const helperObject = `
object WB {
  def esc(s: String): String = {
    if (s == null) return "null"
    val b = new StringBuilder("\"")
    s.foreach {
      case '"' => b.append("\\\"")
      case '\\' => b.append("\\\\")
      case '\n' => b.append("\\n")
      case '\r' => b.append("\\r")
      case '\t' => b.append("\\t")
      case c if c < ' ' => b.append("\\u%04x".format(c.toInt))
      case c => b.append(c)
    }
    b.append('"').toString
  }
  def str(s: String): String = esc(s)
  def obj(fields: (String, String)*): String = "{" + fields.map { case (k, v) => esc(k) + ":" + (if (v == null) "null" else v) }.mkString(",") + "}"
  def arr(items: Seq[String]): String = "[" + items.mkString(",") + "]"
  def write(path: String, json: String): Unit = {
    java.nio.file.Files.write(java.nio.file.Paths.get(path), json.getBytes("UTF-8"))
    ()
  }
}
`

// ScalaStr renders s as a Scala string literal with full escaping. Every
// agent-controlled string embedded in a query goes through this function, so
// it can never terminate the literal and inject Scala code.
func ScalaStr(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(fmt.Sprintf(`\u%04x`, r))
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// Quote renders java.util.regex.Pattern.quote(...) for the given literal so it
// can be embedded safely in CPGQL name(...) regex filters.
func Quote(s string) string {
	return "java.util.regex.Pattern.quote(" + ScalaStr(s) + ")"
}

// EscapeRegex escapes regex metacharacters so a literal matches itself.
func EscapeRegex(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// MatchExpr builds a Scala expression producing a regex that matches the
// literal name either exactly (exact=true) or as a substring. A quoted
// Pattern.quote literal is concatenated, so no user input is interpreted as a
// regular expression.
func MatchExpr(name string, exact bool, caseInsensitive bool) string {
	flags := ""
	if caseInsensitive {
		flags = "(?i)"
	}
	if exact {
		return fmt.Sprintf(`("^" + %s + "$")`, Quote(name))
	}
	return fmt.Sprintf(`("%s.*" + %s + ".*")`, flags, Quote(name))
}

// strVal renders a JSON string value (already escaped) for WB.obj fields.
func strVal(s string) string { return "WB.str(" + ScalaStr(s) + ")" }

// intVal renders an integer JSON value.
func intVal(i int) string { return strconv.Itoa(i) }

// boolVal renders a JSON boolean value.
func boolVal(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// escapeQuoted is a tiny helper for literal patterns embedded in Scala
// closures such as `.filter(m => m.filename.endsWith("..."))`.
func escapeQuoted(s string) string { return ScalaStr(s) }
