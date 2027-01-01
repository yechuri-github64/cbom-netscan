// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package tree

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/internal/certinfo"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// maxDepth is how deep elements may be nested. A real configuration needs
// about 25 levels; without a limit a crafted file could use a lot of memory,
// since the XML decoder remembers every open element.
const maxDepth = 200

// maxNodes is how many elements are kept at most. The inventory limits allow
// about 33,000 tunnels, which need about 1.3 million. maxRepeated is how many
// of them may be in the file more than once, which a firewall never writes and
// which gives a warning each.
var maxNodes, maxRepeated = 3_000_000, 500_000

// maxName is how long a name may be, in bytes. PAN-OS allows a gateway 31
// characters (docs/panos-parser-research.md §1). A name is written again for
// every setting below it, so without a limit a small file could need a lot of
// memory.
const maxName = 255

// Parse reads a configuration file: the XML that a firewall exports, or the
// same configuration inside the <response> of its XML API. location is the
// file name that warnings carry.
//
// Errors give a line number and never quote the file, which holds secrets.
func Parse(r io.Reader, location string) (*Config, error) {
	src := &source{r: r}
	br := bufio.NewReader(src)
	before, err := skipSpace(br)
	if err == nil {
		err = checkStart(br)
	}
	if err != nil {
		return nil, src.or(err)
	}
	p := &parser{dec: xml.NewDecoder(br), before: before, loc: location, again: map[*Node]known{}}
	p.dec.CharsetReader = func(string, io.Reader) (io.Reader, error) { return nil, errCharset }
	if err := p.document(); err != nil {
		return nil, src.or(err)
	}
	p.cfg.Template = p.template
	if err := p.cfg.check(); err != nil {
		return nil, err
	}
	return p.cfg, nil
}

// source remembers an error of the reader, so that it is not reported as a
// fault in the XML.
type source struct {
	r   io.Reader
	err error
}

func (s *source) Read(b []byte) (int, error) {
	n, err := s.r.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

func (s *source) or(err error) error {
	if s.err != nil {
		return s.err
	}
	return err
}

// skipSpace drops a UTF-8 byte order mark and leading white space, and returns
// how many lines that were.
func skipSpace(br *bufio.Reader) (lines int, err error) {
	if head, _ := br.Peek(3); bytes.Equal(head, []byte("\uFEFF")) {
		_, _ = br.Discard(3)
	}
	for {
		b, err := br.ReadByte()
		switch {
		case errors.Is(err, io.EOF):
			return 0, errors.New("the file is empty")
		case err != nil:
			return 0, err
		case b == '\n':
			lines++
		case b != ' ' && b != '\t' && b != '\r':
			return lines, br.UnreadByte()
		}
	}
}

// checkStart recognises files that are often mistaken for a configuration.
func checkStart(br *bufio.Reader) error {
	head, _ := br.Peek(16)
	starts := func(prefixes ...string) bool {
		for _, p := range prefixes {
			if bytes.HasPrefix(head, []byte(p)) {
				return true
			}
		}
		return false
	}
	const export = "export the configuration as XML (Device > Setup > Operations > Export named configuration snapshot)"
	switch {
	case starts("<") && !starts("<\x00"):
		return nil
	case starts("\x1f\x8b", "PK\x03\x04"):
		return errors.New("this is a compressed file, such as a device state bundle; unpack it and use the running configuration inside, or " + export)
	case starts("\xff\xfe", "\xfe\xff", "<\x00", "\x00<"):
		return errors.New("the file is UTF-16; save it as UTF-8")
	case starts("#config-version="):
		return errors.New("this is a FortiOS backup, not a PAN-OS configuration")
	case starts("set "):
		return errors.New("these are set commands, not XML; " + export)
	}
	return errors.New("this is not a PAN-OS configuration, because it does not start with an XML element; " + export +
		". From captured CLI output, remove the prompt and the command line before the XML")
}

var (
	errCharset = errors.New("unsupported character encoding")
	errNoEnd   = errors.New("the file ends in the middle of the configuration, so it is incomplete")
)

type parser struct {
	dec      *xml.Decoder
	before   int // lines skipped before the first element
	loc      string
	depth    int  // of the open element; 0 between elements
	nodes    int  // kept so far
	repeated int  // of them, those that are in the file more than once
	after    bool // whether something came after the end of the configuration
	template bool // whether an element is marked as set by a template of Panorama
	cfg      *Config
	again    map[*Node]known // the groups that the file repeats
}

// known are the elements of a group by name, for those that are repeated.
type known map[struct{ name, entry string }]*Node

// line is the line the decoder has reached.
func (p *parser) line() int {
	line, _ := p.dec.InputPos()
	return line + p.before
}

func (p *parser) errorf(format string, args ...any) error {
	return fmt.Errorf("line %d: "+format, append([]any{p.line()}, args...)...)
}

// token returns the next token. io.EOF is returned as it is, and only between
// elements; every other error is one of the reader's own.
func (p *parser) token() (xml.Token, error) {
	tok, err := p.dec.Token()
	if err != nil {
		// The decoder's messages can quote the file, so they are not used.
		var syntax *xml.SyntaxError
		switch {
		case errors.Is(err, io.EOF) && p.depth == 0:
			return nil, io.EOF
		case errors.Is(err, io.EOF), errors.As(err, &syntax) && syntax.Msg == "unexpected EOF":
			return nil, p.errorf("%w", errNoEnd)
		case errors.Is(err, errCharset):
			return nil, p.errorf("the file is not UTF-8; save it as UTF-8")
		}
		return nil, p.errorf("this is not well-formed XML (a tag, or a character such as & or <, is wrong)")
	}
	switch t := tok.(type) {
	case xml.StartElement:
		if p.depth++; p.depth > maxDepth {
			return nil, p.errorf("the elements are nested more than %d deep", maxDepth)
		}
		p.template = p.template || attr(t, "src") == "tpl"
	case xml.EndElement:
		p.depth--
	case xml.Directive:
		return nil, p.errorf("this is not a PAN-OS configuration, because it has a document type declaration")
	}
	return tok, nil
}

// document reads the whole file. The configuration is its outer element, or
// inside the <response> of the XML API.
func (p *parser) document() error {
	for {
		line := p.line()
		tok, err := p.token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if p.cfg != nil && p.depth == 0 {
				p.trailing(line) // after a complete configuration
				return nil
			}
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := p.outer(t, line); err != nil {
				return err
			}
		case xml.CharData:
			if p.cfg != nil && p.depth == 0 && len(bytes.TrimSpace(t)) > 0 {
				p.trailing(line)
			}
		}
	}
	if p.cfg == nil {
		return errors.New("the file has no <config> element; export the whole configuration")
	}
	return nil
}

func (p *parser) trailing(line int) {
	if !p.after {
		p.after = true
		p.cfg.warn("unexpected-content", "text after the end of the configuration was ignored",
			model.Evidence{Location: p.loc, Line: line})
	}
}

// outer handles an element outside the configuration, or the <config>
// element itself.
func (p *parser) outer(t xml.StartElement, line int) error {
	name := t.Name.Local
	switch {
	case name == "config" && p.cfg != nil:
		return fmt.Errorf("line %d: the file holds a second configuration; use one file for each firewall", line)
	case name == "config":
		p.cfg = &Config{Line: line, Root: &Node{Name: name, Line: line},
			Version: versionAttr(t, "version"), Detail: versionAttr(t, "detail-version")}
		return p.group(p.cfg.Root, rules)
	case p.depth == 1 && name == "response":
		if attr(t, "status") == "error" {
			return fmt.Errorf("line %d: this is an error message of the XML API, not a configuration", line)
		}
		return nil
	case p.depth == 2 && name == "result":
		return nil
	case p.depth == 1 && p.cfg != nil:
		p.trailing(line)
	case p.depth == 1:
		return fmt.Errorf("line %d: this is not a PAN-OS configuration, because its outer element is not <config>", line)
	}
	_, err := p.skip()
	return err
}

func attr(t xml.StartElement, name string) string {
	for _, a := range t.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

// versionAttr returns a version attribute, or "" when it is no version number:
// a template for a configuration can have a placeholder there.
func versionAttr(t xml.StartElement, name string) string {
	if v := attr(t, name); versionRE.MatchString(v) {
		return v
	}
	return ""
}

// group reads the elements below n up to n's end tag. n can have elements
// already, when the file repeats a group.
func (p *parser) group(n *Node, r *rule) error {
	seen := p.again[n]
	if seen == nil {
		seen = known{}
		for _, c := range n.Children {
			seen[c.key()] = c
		}
		if len(seen) > 0 {
			p.again[n] = seen // the file may have it a third time
		}
	}
	for {
		line := p.line()
		tok, err := p.token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			return nil
		case xml.CharData:
			n.Odd = n.Odd || r.isList() && len(bytes.TrimSpace(t)) > 0
		case xml.StartElement:
			sub := r.below(t.Name.Local)
			if sub == nil {
				n.Odd = n.Odd || r.isList()
				if _, err := p.skip(); err != nil {
					return err
				}
				continue
			}
			c := &Node{Name: t.Name.Local, Line: line}
			if c.Name == entry {
				c.Entry = attr(t, "name")
			}
			if max(len(c.Name), len(c.Entry)) > maxName {
				return fmt.Errorf("line %d: a name is longer than %d characters, the most that cbom-netscan reads", line, maxName)
			}
			c.Path = n.pathOf(c)
			old := seen[c.key()]
			if old != nil && sub.keep == keepGroup && c.Name != entry {
				if err := p.group(old, sub); err != nil {
					return err
				}
				continue
			}
			keep, err := p.element(c, sub)
			if err != nil {
				return err
			}
			if !keep {
				continue
			}
			if p.nodes++; p.nodes > maxNodes {
				return p.errorf("the configuration has more than %d settings that would have to be kept", maxNodes)
			}
			if old != nil && c.Name != member {
				if p.repeated++; p.repeated > maxRepeated {
					return p.errorf("the configuration has more than %d settings and entries that are in it more than once", maxRepeated)
				}
				if p.replace(old, c) {
					continue
				}
			}
			seen[c.key()] = c
			n.Children = append(n.Children, c)
		}
	}
}

func (n *Node) key() struct{ name, entry string } {
	return struct{ name, entry string }{n.Name, n.Entry}
}

// replace warns about an entry or a setting that is in the file twice. An
// entry is kept both times, so that the second cannot hide the first. A
// setting takes the place of the one before it, and replace then returns true.
func (p *parser) replace(old, c *Node) bool {
	at := model.Evidence{Location: p.loc, Line: c.Line, Symbol: c.Path}
	if c.Name == entry {
		p.cfg.warn("duplicate-entry", fmt.Sprintf("%s is in the file more than once (before on line %d); every copy is kept, and a setting that names it means the last one", c.Path, old.Line), at)
		return false
	}
	p.cfg.warn("duplicate-setting", fmt.Sprintf("%s is set more than once (before on line %d); the last one is used", c.Path, old.Line), at)
	*old = *c
	return true
}

func (c *Config) warn(code, message string, at model.Evidence) {
	c.Warnings = append(c.Warnings, model.Warning{Code: code, Message: message, Ev: at})
}

// element reads what r keeps of c, whose start tag has been read. keep is
// false for a part of which only the presence matters and that is empty.
func (p *parser) element(c *Node, r *rule) (keep bool, err error) {
	switch r.keep {
	case keepText:
		err = p.text(c)
	case keepSecret:
		c.Form, err = p.secret()
	case keepPresence:
		// An entry is there even when it holds nothing but its name.
		keep, err = p.skip()
		return keep || c.Name == entry, err
	default:
		err = p.group(c, r)
	}
	return true, err
}

// pathOf is the path of c, an element below n (Node.Path).
func (n *Node) pathOf(c *Node) string {
	switch {
	case c.Name == member:
		return n.Path
	case c.Name == entry && n.Name == "devices":
		return "" // always localhost.localdomain
	case c.Name == entry:
		return n.Path + "/" + c.Entry
	case c.Name == "devices" && n.Name == "config":
		return ""
	case n.Path == "":
		return c.Name
	case n.Name == entry:
		return n.Path + "/" + c.Name
	}
	return n.Path + " " + c.Name
}

// skip reads up to the end tag of the current element without keeping
// anything, and reports whether the element had any content.
func (p *parser) skip() (content bool, err error) {
	for end := p.depth - 1; p.depth > end; {
		tok, err := p.token()
		if err != nil {
			return false, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			content = true
		case xml.CharData:
			content = content || len(bytes.TrimSpace(t)) > 0
		}
	}
	return content, nil
}

// text reads the text of c, the current element, up to its end tag. Text inside
// elements below it is left out, and c is Odd then.
func (p *parser) text(c *Node) (err error) {
	var b strings.Builder
	c.Odd, err = p.chars(func(t []byte) { b.Write(t) })
	c.Text = strings.TrimSpace(b.String())
	return err
}

// secret reads the text of a secret and returns only its form.
func (p *parser) secret() (Form, error) {
	form := Empty
	_, err := p.chars(func(t []byte) {
		if t = bytes.TrimSpace(t); form == Empty && len(t) > 0 {
			form = formOf(t)
		}
	})
	return form, err
}

// chars calls use with each piece of the current element's own text, and
// reports whether there are elements below it.
func (p *parser) chars(use func([]byte)) (elements bool, err error) {
	for own := p.depth; ; {
		tok, err := p.token()
		if err != nil {
			return false, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			elements = true
		case xml.CharData:
			if p.depth == own {
				use(t)
			}
		case xml.EndElement:
			if p.depth < own {
				return elements, nil
			}
		}
	}
}

// encryptedRE matches a secret encrypted with the master key: a hyphen, a
// base64 version number of one byte, and base64 data, "-AQ==…" in every file
// seen (docs/panos-parser-research.md §1).
var encryptedRE = regexp.MustCompile(`^-[A-Za-z0-9+/]{2}==[A-Za-z0-9+/]{16}`)

func formOf(text []byte) Form {
	switch {
	case encryptedRE.Match(text):
		return Encrypted
	case len(bytes.Trim(text, "*")) == 0:
		return Masked
	case bytes.HasPrefix(text, []byte("-----BEGIN ")):
		if form := certinfo.PEMKeyForm(string(text)); form != certinfo.FormOther {
			return Form(form)
		}
	}
	return Plaintext
}

// check refuses a file that has no firewall configuration in it.
func (c *Config) check() error {
	for _, path := range panorama {
		if has(c.Root, path) {
			return errors.New("this is the configuration of a Panorama management server (it has device groups or templates), which is not supported yet; " +
				"use the configuration of each firewall instead, on a managed firewall the output of show config merged")
		}
	}
	if len(c.Root.Entries("devices")) == 0 {
		return errors.New("the configuration has no <devices> part, so it is incomplete")
	}
	return nil
}
