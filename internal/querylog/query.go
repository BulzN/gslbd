package querylog

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Query language, after Vinyl's VSL query expressions (vsl-query(7)):
//
//	expr     = or
//	or       = and { "or" and }
//	and      = not { "and" not }
//	not      = "not" not | "(" expr ")" | field [ op operand ]
//	op       = "==" | "!=" | "<" | "<=" | ">" | ">="   (numbers, rcode, qtype)
//	         | "eq" | "ne"                             (strings)
//	         | "~"  | "!~"                             (regular expressions)
//	         | "in"                                    (CIDR, addresses only)
//	operand  = quoted string ('...' or "...") or bare word [A-Za-z0-9+-_.*/:]
//
// Precedence as in VSL: not, then and, then or. Fields: qname, qtype,
// rcode, transport, client, ecs, answer, answers, and the flags edns, tc,
// cookie (a bare field tests the flag, or presence for ecs/answer).
//
// Differences from VSL, on purpose: regular expressions are Go's RE2
// (linear time, so a reader cannot stall the hub with a pathological
// pattern), and "in" matches addresses against CIDR prefixes.
//
// Examples:
//
//	rcode == SERVFAIL
//	qname ~ "^api\." and transport eq tcp
//	client in 192.0.2.0/24 and not rcode == NOERROR
//	ecs in 10.0.0.0/8 or answers == 0
type Query struct{ root node }

type node interface{ eval(*Record) bool }

// Match reports whether r is selected. An empty query selects everything.
func (q *Query) Match(r *Record) bool { return q.root == nil || q.root.eval(r) }

// Parse compiles a query. Errors name the offending position.
func Parse(src string) (*Query, error) {
	p := &parser{src: src}
	p.next()
	if p.tok.kind == tEOF {
		return &Query{}, nil
	}
	n, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.tok.kind != tEOF {
		return nil, p.errorf("unexpected %q", p.tok.text)
	}
	return &Query{root: n}, nil
}

type tokKind int

const (
	tEOF tokKind = iota
	tWord
	tString
	tOp
	tLParen
	tRParen
)

type token struct {
	kind tokKind
	text string
	pos  int
}

type parser struct {
	src string
	off int
	tok token
}

func (p *parser) errorf(format string, a ...any) error {
	return fmt.Errorf("query: column %d: %s", p.tok.pos+1, fmt.Sprintf(format, a...))
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("+-_.*/:", c) >= 0
}

func (p *parser) next() {
	for p.off < len(p.src) && (p.src[p.off] == ' ' || p.src[p.off] == '\t') {
		p.off++
	}
	start := p.off
	if p.off >= len(p.src) {
		p.tok = token{kind: tEOF, pos: start}
		return
	}
	c := p.src[p.off]
	switch {
	case c == '(':
		p.off++
		p.tok = token{kind: tLParen, text: "(", pos: start}
	case c == ')':
		p.off++
		p.tok = token{kind: tRParen, text: ")", pos: start}
	case c == '"' || c == '\'':
		var b strings.Builder
		p.off++
		for p.off < len(p.src) && p.src[p.off] != c {
			if p.src[p.off] == '\\' && p.off+1 < len(p.src) {
				p.off++
			}
			b.WriteByte(p.src[p.off])
			p.off++
		}
		if p.off >= len(p.src) {
			p.tok = token{kind: tEOF, pos: start} // unterminated: reported by the caller
			p.off = len(p.src)
			return
		}
		p.off++
		p.tok = token{kind: tString, text: b.String(), pos: start}
	case strings.IndexByte("=!<>~", c) >= 0:
		for _, op := range []string{"==", "!=", "<=", ">=", "!~", "<", ">", "~"} {
			if strings.HasPrefix(p.src[p.off:], op) {
				p.off += len(op)
				p.tok = token{kind: tOp, text: op, pos: start}
				return
			}
		}
		p.off++
		p.tok = token{kind: tOp, text: string(c), pos: start}
	case isWordByte(c):
		for p.off < len(p.src) && isWordByte(p.src[p.off]) {
			p.off++
		}
		p.tok = token{kind: tWord, text: p.src[start:p.off], pos: start}
	default:
		p.off++
		p.tok = token{kind: tOp, text: string(c), pos: start}
	}
}

func (p *parser) isWord(w string) bool { return p.tok.kind == tWord && p.tok.text == w }

func (p *parser) or() (node, error) {
	l, err := p.and()
	for err == nil && p.isWord("or") {
		p.next()
		var r node
		if r, err = p.and(); err == nil {
			l = orNode{l, r}
		}
	}
	return l, err
}

func (p *parser) and() (node, error) {
	l, err := p.not()
	for err == nil && p.isWord("and") {
		p.next()
		var r node
		if r, err = p.not(); err == nil {
			l = andNode{l, r}
		}
	}
	return l, err
}

func (p *parser) not() (node, error) {
	switch {
	case p.isWord("not"):
		p.next()
		n, err := p.not()
		return notNode{n}, err
	case p.tok.kind == tLParen:
		p.next()
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.tok.kind != tRParen {
			return nil, p.errorf("missing )")
		}
		p.next()
		return n, nil
	case p.tok.kind == tWord:
		return p.comparison()
	}
	return nil, p.errorf("expected a field, \"not\" or \"(\", got %q", p.tok.text)
}

// Field kinds.
const (
	fString = iota
	fEnumRcode
	fEnumType
	fInt
	fAddr
	fPrefix
	fFlag
)

var fields = map[string]int{
	"qname": fString, "transport": fString, "rcode": fEnumRcode, "qtype": fEnumType, "answers": fInt,
	"client": fAddr, "answer": fAddr, "ecs": fPrefix, "edns": fFlag, "tc": fFlag, "cookie": fFlag,
}

func (p *parser) comparison() (node, error) {
	name := p.tok.text
	kind, ok := fields[name]
	if !ok {
		return nil, p.errorf("unknown field %q", name)
	}
	p.next()
	op := ""
	switch {
	case p.tok.kind == tOp:
		op = p.tok.text
	case p.isWord("eq"), p.isWord("ne"), p.isWord("in"):
		op = p.tok.text
	}
	if op == "" { // bare field: a flag, or presence of ecs/answer
		switch kind {
		case fFlag, fAddr, fPrefix:
			return presence{name}, nil
		}
		return nil, p.errorf("field %q needs an operator", name)
	}
	p.next()
	if p.tok.kind != tWord && p.tok.kind != tString {
		return nil, p.errorf("expected an operand after %q", op)
	}
	operand := p.tok.text
	defer p.next()

	switch op {
	case "~", "!~":
		if kind != fString {
			return nil, p.errorf("%s applies to qname and transport only", op)
		}
		re, err := regexp.Compile(operand)
		if err != nil {
			return nil, p.errorf("regexp: %v", err)
		}
		return regexNode{field: name, re: re, neg: op == "!~"}, nil
	case "in":
		pfx, err := netip.ParsePrefix(operand)
		if err != nil || (kind != fAddr && kind != fPrefix) {
			return nil, p.errorf("\"in\" needs an address field and a CIDR operand")
		}
		return inNode{field: name, pfx: pfx.Masked()}, nil
	}
	switch kind {
	case fString:
		if op != "eq" && op != "ne" && op != "==" && op != "!=" {
			return nil, p.errorf("%s compares strings with eq, ne, ~ or !~", name)
		}
		v := strings.ToLower(operand)
		if name == "qname" && !strings.HasSuffix(v, ".") {
			v += "."
		}
		return strNode{field: name, v: v, neg: op == "ne" || op == "!="}, nil
	case fAddr:
		a, err := netip.ParseAddr(operand)
		if err != nil || (op != "==" && op != "!=" && op != "eq" && op != "ne") {
			return nil, p.errorf("%s compares with ==, != or in", name)
		}
		return addrNode{field: name, a: a.Unmap(), neg: op == "!=" || op == "ne"}, nil
	case fEnumRcode, fEnumType, fInt:
		v, err := p.number(kind, operand)
		if err != nil {
			return nil, err
		}
		cmp := map[string]int{"==": 0, "eq": 0, "!=": 1, "ne": 1, "<": 2, "<=": 3, ">": 4, ">=": 5}
		c, ok := cmp[op]
		if !ok {
			return nil, p.errorf("bad operator %q for %s", op, name)
		}
		return numNode{field: name, v: v, cmp: c}, nil
	}
	return nil, p.errorf("bad operator %q for %s", op, name)
}

func (p *parser) number(kind int, s string) (int, error) {
	if v, err := strconv.Atoi(s); err == nil {
		return v, nil
	}
	up := strings.ToUpper(s)
	switch kind {
	case fEnumRcode:
		for c, n := range rcodeNames {
			if n == up {
				return int(c), nil
			}
		}
	case fEnumType:
		for t, n := range typeNames {
			if n == up {
				return int(t), nil
			}
		}
	}
	return 0, p.errorf("%q is not a number or a known name", s)
}

type (
	orNode    struct{ l, r node }
	andNode   struct{ l, r node }
	notNode   struct{ n node }
	presence  struct{ field string }
	regexNode struct {
		field string
		re    *regexp.Regexp
		neg   bool
	}
	inNode struct {
		field string
		pfx   netip.Prefix
	}
	strNode struct {
		field, v string
		neg      bool
	}
	addrNode struct {
		field string
		a     netip.Addr
		neg   bool
	}
	numNode struct {
		field  string
		v, cmp int
	}
)

func (n orNode) eval(r *Record) bool  { return n.l.eval(r) || n.r.eval(r) }
func (n andNode) eval(r *Record) bool { return n.l.eval(r) && n.r.eval(r) }
func (n notNode) eval(r *Record) bool { return !n.n.eval(r) }

func (n presence) eval(r *Record) bool {
	switch n.field {
	case "edns":
		return r.EDNS
	case "tc":
		return r.TC
	case "cookie":
		return r.Cookie
	case "ecs":
		return r.ECS.IsValid()
	case "answer":
		return r.Answer.IsValid()
	case "client":
		return r.Client.IsValid()
	}
	return false
}

func str(r *Record, field string) string {
	if field == "transport" {
		return transportName(r.TCP)
	}
	return r.Qname()
}

func (n regexNode) eval(r *Record) bool { return n.re.MatchString(str(r, n.field)) != n.neg }
func (n strNode) eval(r *Record) bool   { return (str(r, n.field) == n.v) != n.neg }

func (n inNode) eval(r *Record) bool {
	switch n.field {
	case "client":
		return n.pfx.Contains(r.Client)
	case "answer":
		return n.pfx.Contains(r.Answer)
	case "ecs":
		return r.ECS.IsValid() && n.pfx.Contains(r.ECS.Addr()) && r.ECS.Bits() >= n.pfx.Bits()
	}
	return false
}

func (n addrNode) eval(r *Record) bool {
	a := r.Client
	if n.field == "answer" {
		a = r.Answer
	}
	return (a == n.a) != n.neg
}

func (n numNode) eval(r *Record) bool {
	var v int
	switch n.field {
	case "rcode":
		v = int(r.Rcode)
	case "qtype":
		v = int(r.Qtype)
	case "answers":
		v = int(r.Answers)
	}
	switch n.cmp {
	case 0:
		return v == n.v
	case 1:
		return v != n.v
	case 2:
		return v < n.v
	case 3:
		return v <= n.v
	case 4:
		return v > n.v
	default:
		return v >= n.v
	}
}
