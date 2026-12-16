// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package tree

import (
	"fmt"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/lexer"
)

// assignScopes places the top-level blocks into scopes according to the
// VDOM mode. When the header did not declare a mode, a top-level
// "config vdom" block means multi-VDOM; otherwise the file is single-VDOM.
// The lexer's vdom-mode-unknown warning is kept in that case.
//
// Multi-VDOM layout (research notes §1.3, verified on 7.6.7 build 3704):
//
//	config vdom / edit root / next / edit dmz / next / end   VDOM declarations
//	config global / config system … / end / … / end           global scope
//	config vdom / edit root / config … / end / end            one per VDOM
//
// A VDOM's declaration and its content block land in the same scope, because
// scopes are keyed by Scope{Kind, Name}.
func (t *Tree) assignScopes(roots []*Block) error {
	t.VDOMMode = t.vdomMode(roots)
	if t.VDOMMode == lexer.VDOMSingle {
		t.assignSingle(roots)
		return nil
	}
	return t.assignMulti(roots)
}

// vdomMode is the header's VDOM mode or, when the header does not say,
// multi-VDOM if there is a top-level config vdom block and single-VDOM
// otherwise (VDOMModeDetected is then set).
func (t *Tree) vdomMode(roots []*Block) lexer.VDOMMode {
	if t.Header.VDOMMode != lexer.VDOMUnknown {
		return t.Header.VDOMMode
	}
	t.VDOMModeDetected = true
	for _, b := range roots {
		if b.Path == "vdom" {
			return lexer.VDOMMulti
		}
	}
	return lexer.VDOMSingle
}

// assignSingle places every top-level block of a single-VDOM backup into
// its one scope. A top-level config vdom or config global contradicts a
// header that declares single-VDOM, and is warned about.
func (t *Tree) assignSingle(roots []*Block) {
	if !t.VDOMModeDetected {
		for _, b := range roots {
			if b.Path == "vdom" || b.Path == "global" {
				t.warn(b.Line, "config "+b.Path, "vdom-mode-conflict",
					"header declares single-VDOM (vdom=0) but the file has a top-level config "+b.Path+" block; it is kept as an ordinary block")
			}
		}
	}
	t.add(ScopeSingle, roots...)
}

// assignMulti places the blocks of a multi-VDOM backup: those in config
// global into the global scope, those in each VDOM's edit into its scope,
// and any other top-level block into the global scope.
func (t *Tree) assignMulti(roots []*Block) error {
	var stray []*Block
	for _, b := range roots {
		switch b.Path {
		case "global":
			if len(b.Attrs) > 0 || len(b.Entries) > 0 {
				t.warn(b.Line, "config global", "unexpected-content",
					"config global has set or edit lines directly inside it; they are ignored")
			}
			t.add(ScopeGlobal, b.Blocks...)
		case "vdom":
			if err := t.addVDOMs(b); err != nil {
				return err
			}
		default:
			stray = append(stray, b)
			t.add(ScopeGlobal, b)
		}
	}
	t.warnStray(stray)
	return nil
}

// addVDOMs places the blocks of each edit of a top-level config vdom into
// that VDOM's scope.
func (t *Tree) addVDOMs(b *Block) error {
	if len(b.Attrs) > 0 || len(b.Blocks) > 0 {
		t.warn(b.Line, "config vdom", "unexpected-content",
			"config vdom has set or config lines outside an edit; they are ignored")
	}
	for _, e := range b.Entries {
		if e.Name == "" {
			return fmt.Errorf("fortios tree: line %d: empty vdom name", e.Line)
		}
		if len(e.Attrs) > 0 {
			t.warn(e.Line, "config vdom", "unexpected-content",
				fmt.Sprintf("edit %q in config vdom has set lines directly inside it; they are ignored", e.Name))
		}
		t.add(VDOM(e.Name), e.Blocks...)
	}
	return nil
}

// warnStray warns once about the top-level blocks of a multi-VDOM backup
// that are outside config global and config vdom: one warning, not one per
// block, since a per-VDOM export has dozens of them.
func (t *Tree) warnStray(stray []*Block) {
	switch n := len(stray); {
	case n == 1:
		t.warn(stray[0].Line, "config "+stray[0].Path, "unexpected-content",
			"top-level config block outside config global and config vdom in a multi-VDOM backup; placed in the global scope")
	case n > 1:
		t.warn(stray[0].Line, "config "+stray[0].Path, "unexpected-content",
			fmt.Sprintf("%d top-level config blocks outside config global and config vdom in a multi-VDOM backup, the first here; placed in the global scope (a per-VDOM export looks like this)", n))
	}
}
