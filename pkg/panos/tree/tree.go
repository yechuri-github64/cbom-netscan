// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package tree reads a PAN-OS configuration file (XML) and keeps only the
// settings the extractors use.
//
//	cfg, err := tree.Parse(r, "fw01.xml")
//	for _, gw := range cfg.Device("network/ike/gateway/*") {
//	    if v := gw.Get("protocol/version"); v != nil { … v.Text, v.Line … }
//	}
//
// A configuration holds far more than cryptography: addresses, users, rules,
// and secrets. The reader has a list of the paths it keeps (paths.go) and
// drops everything else while reading. Of a secret it keeps only how it is
// stored (Form), never the text.
package tree

import (
	"regexp"
	"slices"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// Node is one element of the configuration.
type Node struct {
	Name  string // the element's name; "entry" for an entry of a table
	Entry string // an entry's name
	// Path says where the element is, for evidence: element names separated
	// by spaces, an entry's name between slashes, without the wrapping
	// <config> and <devices> elements. For example
	// "network ike gateway/branch1/protocol version".
	Path string
	Line int
	Text string // a setting's text; empty for a secret, a table or a group
	// Odd says that the element does not have the form that PAN-OS writes: a
	// setting with elements in it, or a list with text of its own or with
	// anything but members. What it sets is not known.
	Odd bool
	// Form says how a secret is stored; empty for anything else.
	Form     Form
	Children []*Node
}

// Form says how a secret is stored in the file. The secret itself is never
// kept.
type Form string

// The forms of a secret. A private key can also have one of the PEM forms of
// package certinfo.
const (
	Empty     Form = "empty"
	Encrypted Form = "encrypted" // with the firewall's master key
	Masked    Form = "masked"    // asterisks
	Plaintext Form = "plaintext" // anything else, also the name of a variable
)

// Get returns the element at path below n, such as "protocol/ikev2/dpd", or
// nil if there is none. n may be nil. Entries are not found this way: a table
// can hold several.
func (n *Node) Get(path string) *Node {
	for name := range strings.SplitSeq(path, "/") {
		if n = n.child(name); n == nil {
			return nil
		}
	}
	return n
}

// child returns the element of this name directly below n. There is at most
// one: the reader joins a group that the file repeats, and keeps the last of a
// repeated setting.
func (n *Node) child(name string) *Node {
	if n == nil {
		return nil
	}
	for _, c := range n.Children {
		if c.Name == name && name != entry && name != member {
			return c
		}
	}
	return nil
}

// Entries returns the entries of the table at path below n, in file order.
func (n *Node) Entries(path string) []*Node { return n.Get(path).named(entry) }

// Members returns the members of the list at path below n, in file order. A list
// that is Odd comes first itself, so that it is not taken for one that the file
// does not have.
func (n *Node) Members(path string) []*Node {
	list := n.Get(path)
	if list != nil && list.Odd {
		return append([]*Node{list}, list.named(member)...)
	}
	return list.named(member)
}

func (n *Node) named(name string) []*Node {
	if n == nil {
		return nil
	}
	var out []*Node
	for _, c := range n.Children {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// Config is what the reader kept of one configuration file.
type Config struct {
	// Version and Detail are the version attributes of the <config> element,
	// or empty when the file has none or they are no version number. Version
	// names the release family, such as "11.2.0" in a file of any 11.2
	// release; Detail, which newer releases write, the exact release.
	Version, Detail string
	// Template says that the file marks elements as set by a template of
	// Panorama. It then has what Panorama sets, not only what is set on the
	// firewall itself (docs/panos-parser-research.md §1).
	Template bool
	Line     int // of the <config> element
	Root     *Node
	Warnings []model.Warning
}

// Device returns the elements at path in the firewall's own part of the
// configuration (config/devices/entry). A path may end in "/*" for the
// entries of a table.
func (c *Config) Device(path string) []*Node {
	var out []*Node
	for _, d := range c.Root.Entries("devices") {
		out = append(out, find(d, path)...)
	}
	return out
}

// find returns the elements at path below n, where "*" stands for every entry
// of a table.
func find(n *Node, path string) []*Node {
	head, rest, more := strings.Cut(path, "/")
	var next []*Node
	if head == "*" {
		next = n.named(entry)
	} else if c := n.child(head); c != nil {
		next = []*Node{c}
	}
	if !more {
		return next
	}
	var out []*Node
	for _, c := range next {
		out = append(out, find(c, rest)...)
	}
	return out
}

// has reports whether find would return any element.
func has(n *Node, path string) bool {
	head, rest, more := strings.Cut(path, "/")
	if head != "*" {
		c := n.child(head)
		return c != nil && (!more || has(c, rest))
	}
	return slices.ContainsFunc(n.Children, func(c *Node) bool { return c.Name == entry && (!more || has(c, rest)) })
}

// Find returns the elements at path below the <config> element, where "*"
// stands for every entry of a table.
func (c *Config) Find(path string) []*Node { return find(c.Root, path) }

// Vsys returns the entries of the virtual systems.
func (c *Config) Vsys() []*Node { return c.Device("vsys/*") }

var versionRE = regexp.MustCompile(`^([0-9]{1,3}\.[0-9]{1,3})\.([0-9]{1,3})(-[a-z]{1,2}[0-9]{1,3})?$`)

// Firmware is the PAN-OS release that wrote the file, as exactly as the file
// says it: "11.2.7", or "11.2" when it only names the family, or "" when it
// has no version.
func (c *Config) Firmware() string {
	if c.Detail != "" {
		return c.Detail
	}
	m := versionRE.FindStringSubmatch(c.Version)
	if m == nil {
		return ""
	}
	// Every release of a family writes x.y.0, so a zero does not say that
	// this is the first release.
	if m[2] == "0" && m[3] == "" {
		return m[1]
	}
	return c.Version
}

// Branch is the release family, such as "11.2", or "" when it is unknown.
func (c *Config) Branch() string {
	for _, v := range []string{c.Detail, c.Version} {
		if m := versionRE.FindStringSubmatch(v); m != nil {
			return m[1]
		}
	}
	return ""
}
