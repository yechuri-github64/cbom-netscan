// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package tree_test

import (
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/lexer"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/tree"
)

// CLI output pasted from a terminal can carry a pager line or a prompt
// after the first line. --no-header does not guess around them: the parse
// fails with the line, so the user removes them, rather than producing a
// CBOM from a damaged capture.
func TestNoHeaderDamagedCapture(t *testing.T) {
	for name, input := range map[string]string{
		"pager line inside":   "config system global\n    set hostname fw01\n--More--\n    set strong-crypto enable\nend\n",
		"prompt at the end":   "config system global\n    set hostname fw01\nend\nFGT01 # \n",
		"two commands pasted": "config system global\nend\nFGT01 # show full-configuration system ssh-config\nconfig system ssh-config\nend\n",
	} {
		_, err := tree.ParseWithOptions(strings.NewReader(input), lexer.Options{NoHeader: true})
		if err == nil || !strings.Contains(err.Error(), "line") {
			t.Errorf("%s: err = %v, want a parse error naming the line", name, err)
		}
	}
}
