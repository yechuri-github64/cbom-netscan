// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package tree

import (
	"fmt"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/lexer"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// maxName is how long a config path may be, and the name of a VDOM, tunnel or
// certificate, in bytes. The CBOM and the warnings repeat them for every
// setting below, so without a limit a small backup could need a lot of memory.
// FortiOS allows 79 characters in them at most
// (docs/fortios-parser-research.md §8).
const maxName = 255

// maxWarnings is how many warnings build keeps, about entries that are in a
// table twice or have no next. Each needs many times the memory of the lines
// it is about, and FortiOS writes neither.
var maxWarnings = 500_000

// frame is one open config block or edit entry on the parse stack.
// Exactly one of block and entry is set.
type frame struct {
	block *Block
	entry *Entry
}

func errAt(line int, format string, args ...any) error {
	return fmt.Errorf("fortios tree: line %d: %s", line, fmt.Sprintf(format, args...))
}

// nextToken returns the next token that is not a comment.
func nextToken(l *lexer.Lexer) (lexer.Token, error) {
	for {
		tok, err := l.Next()
		if err != nil || tok.Kind != lexer.TokComment {
			return tok, err
		}
	}
}

// build turns the token stream into top-level blocks.
//
// The lexer emits no newline tokens, so a statement is its keyword plus every
// following token that starts on the same line. That keeps "set action next"
// as a value instead of a next statement, and lets a multi-line PEM value,
// which starts on the set line, stay part of its set.
//
// An explicit stack is used instead of recursion so deeply nested input
// cannot exhaust the goroutine stack.
//
// Errors never quote attribute values or stray tokens, only keywords, config
// paths and edit names, so a malformed secret cannot end up in an error.
func build(l *lexer.Lexer) ([]*Block, []model.Warning, error) {
	b := builder{editNames: map[*Block]map[string]int{}}
	tok, err := nextToken(l)
	for err == nil && tok.Kind != lexer.TokEOF {
		kw := tok
		var args []string
		if args, tok, err = statementArgs(l, kw.Line); err != nil {
			break
		}
		if err := b.statement(kw, args); err != nil {
			return nil, nil, err
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("fortios tree: %w", err)
	}
	if err := b.unclosed(); err != nil {
		return nil, nil, err
	}
	return b.roots, b.warns, nil
}

// statementArgs reads the tokens on the keyword's line, and returns them and
// the first token after them.
func statementArgs(l *lexer.Lexer, line int) ([]string, lexer.Token, error) {
	var args []string
	for {
		tok, err := nextToken(l)
		if err != nil || tok.Kind == lexer.TokEOF || tok.Line != line {
			return args, tok, err
		}
		args = append(args, tok.Value)
	}
}

// builder is build's state: the top-level blocks so far, the open blocks
// and entries, and the warnings.
type builder struct {
	roots []*Block
	stack []frame
	warns []model.Warning
	// The edit names of each open block, with the line of the first use, so
	// a duplicate is found in O(1) however many entries the table has.
	editNames map[*Block]map[string]int
}

// warn keeps a warning about line, and fails when there are too many.
func (b *builder) warn(line int, symbol, code, msg string) error {
	if len(b.warns) >= maxWarnings {
		return errAt(line, "more than %d entries are repeated or have no next", maxWarnings)
	}
	b.warns = append(b.warns, model.Warning{
		Code:    code,
		Message: msg,
		Ev:      model.Evidence{Line: line, Symbol: symbol},
	})
	return nil
}

// checkName refuses a name or a config path that is too long. The error does
// not quote it.
func checkName(line int, name string) error {
	if len(name) > maxName {
		return errAt(line, "a name is longer than %d characters, the most that cbom-netscan reads", maxName)
	}
	return nil
}

// namesRepeated reports whether the CBOM repeats the names in the table at
// path. Other tables may have longer names, such as the 511 characters that
// FortiOS allows in user adgrp.
func namesRepeated(path string) bool {
	return path == "vdom" || strings.HasPrefix(path, "vpn ipsec ") ||
		strings.HasPrefix(path, "vpn certificate ") || strings.HasPrefix(path, "certificate ")
}

// top is the innermost open block or entry, or nil at the top level.
func (b *builder) top() *frame {
	if len(b.stack) == 0 {
		return nil
	}
	return &b.stack[len(b.stack)-1]
}

// statement applies one statement: its keyword and the rest of its line.
func (b *builder) statement(kw lexer.Token, args []string) error {
	switch line := kw.Line; kw.Kind {
	case lexer.TokConfig:
		return b.config(line, args)
	case lexer.TokEdit:
		return b.edit(line, args)
	case lexer.TokSet, lexer.TokUnset:
		return b.set(kw, args)
	case lexer.TokNext:
		return b.next(line, args)
	case lexer.TokEnd:
		return b.end(line, args)
	case lexer.TokString:
		return errAt(line, "unexpected quoted string; expected config, edit, set, unset, next, or end")
	default:
		return errAt(line, "unexpected word; expected config, edit, set, unset, next, or end")
	}
}

// config opens a block, in the open entry or block or at the top level.
func (b *builder) config(line int, args []string) error {
	if len(args) == 0 {
		return errAt(line, "config without a path")
	}
	blk := &Block{Path: strings.Join(args, " "), Line: line}
	if err := checkName(line, blk.Path); err != nil {
		return err
	}
	switch top := b.top(); {
	case top == nil:
		b.roots = append(b.roots, blk)
	case top.entry != nil:
		top.entry.Blocks = append(top.entry.Blocks, blk)
	default:
		top.block.Blocks = append(top.block.Blocks, blk)
	}
	b.stack = append(b.stack, frame{block: blk})
	return nil
}

// edit opens an entry in the open block, and warns about a second entry of
// the same name.
func (b *builder) edit(line int, args []string) error {
	top := b.top()
	switch {
	case top == nil:
		return errAt(line, "edit outside a config block")
	case top.entry != nil:
		return errAt(line, "edit inside edit %q (line %d); missing next", top.entry.Name, top.entry.Line)
	case len(args) != 1:
		return errAt(line, "edit needs exactly one name, got %d", len(args))
	}
	e := &Entry{Name: args[0], Line: line}
	if namesRepeated(top.block.Path) {
		if err := checkName(line, e.Name); err != nil {
			return err
		}
	}
	names := b.editNames[top.block]
	if names == nil {
		names = map[string]int{}
		b.editNames[top.block] = names
	}
	if first, dup := names[e.Name]; dup {
		if err := b.warn(line, top.block.Path+"/"+e.Name, "duplicate-edit-name",
			fmt.Sprintf("config %q has a second edit %q (line %d); the first was at line %d", top.block.Path, e.Name, line, first)); err != nil {
			return err
		}
	} else {
		names[e.Name] = line
	}
	top.block.Entries = append(top.block.Entries, e)
	b.stack = append(b.stack, frame{entry: e})
	return nil
}

// set adds a set or unset line to the open entry or block.
func (b *builder) set(kw lexer.Token, args []string) error {
	line, unset, top := kw.Line, kw.Kind == lexer.TokUnset, b.top()
	switch {
	case top == nil:
		return errAt(line, "%s outside a config block", kw.Value)
	case len(args) == 0:
		return errAt(line, "%s without a field name", kw.Value)
	case unset && len(args) > 1:
		return errAt(line, "unset takes only a field name")
	}
	a := &Attr{Key: args[0], Line: line, Unset: unset}
	if !unset {
		a.Values = append([]string{}, args[1:]...)
	}
	if top.entry != nil {
		top.entry.Attrs = append(top.entry.Attrs, a)
	} else {
		top.block.Attrs = append(top.block.Attrs, a)
	}
	return nil
}

// next closes the open entry.
func (b *builder) next(line int, args []string) error {
	switch top := b.top(); {
	case len(args) > 0:
		return errAt(line, "next takes no arguments")
	case top == nil:
		return errAt(line, "next without a matching edit")
	case top.block != nil:
		return errAt(line, "next without a matching edit (inside config %q from line %d)", top.block.Path, top.block.Line)
	}
	b.stack = b.stack[:len(b.stack)-1]
	return nil
}

// end closes the open block, and an open entry in it first.
func (b *builder) end(line int, args []string) error {
	top := b.top()
	switch {
	case len(args) > 0:
		return errAt(line, "end takes no arguments")
	case top == nil:
		return errAt(line, "end without a matching config")
	}
	// end while an edit is open is an implied next: close the edit,
	// then the config block around it.
	//
	// For a top-level "config vdom" this is the normal layout: every
	// per-VDOM section of a multi-VDOM backup is
	// "config vdom / edit <name> / … / end" with no next (verified on
	// FortiOS 7.6.7 build 3704), so it is not warned about. Anywhere
	// else, real backups write next and the omission is warned about,
	// because it usually comes from a doc example or a hand edit.
	if top.entry != nil {
		vdomWrapper := len(b.stack) == 2 && b.stack[0].block.Path == "vdom"
		if !vdomWrapper {
			if err := b.warn(line, "edit "+top.entry.Name, "implied-next",
				fmt.Sprintf("end closes edit %q (line %d) without a next; treated as next then end", top.entry.Name, top.entry.Line)); err != nil {
				return err
			}
		}
		b.stack = b.stack[:len(b.stack)-1]
	}
	delete(b.editNames, b.stack[len(b.stack)-1].block)
	b.stack = b.stack[:len(b.stack)-1]
	return nil
}

// unclosed reports a block or entry still open at the end of the file.
func (b *builder) unclosed() error {
	f := b.top()
	switch {
	case f == nil:
		return nil
	case f.entry != nil:
		return fmt.Errorf("fortios tree: unexpected end of file: edit %q (line %d) has no next", f.entry.Name, f.entry.Line)
	default:
		return fmt.Errorf("fortios tree: unexpected end of file: config %q (line %d) has no end", f.block.Path, f.block.Line)
	}
}
