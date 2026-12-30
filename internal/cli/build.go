// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/yechuri-github64/cbom-netscan/pkg/emit/cdx16"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// reader reads the backup of one maker's firewalls. name is the backup's
// name in evidence and warnings.
type reader func(data []byte, name string, o readOpts) (*contents, error)

// contents is what a reader finds in a backup.
type contents struct {
	warnings []model.Warning // about how the backup is written
	// extract adds the cryptography to inv, and returns the metadata
	// properties of the CBOM. now is the reference time for certificate
	// expiry, zero if there is none.
	extract func(inv *model.Inventory, now time.Time) map[string]string
}

// addBuildFlags adds the flags of the commands that write the CBOM of a
// backup.
func addBuildFlags(cmd *cobra.Command, o *readOpts) {
	cmd.Flags().StringVarP(&o.out, "output", "o", "", "write the CBOM to this file instead of stdout (- means stdout)")
	cmd.Flags().BoolVar(&o.force, "force", false, "overwrite the output file if it already exists")
	cmd.Flags().BoolVar(&o.reproducible, "reproducible", false, "derive serialNumber from the input and tool version; timestamp from SOURCE_DATE_EPOCH or omitted")
	addReadFlags(cmd, o)
}

// addReadFlags adds the flags for reading a backup, the same for every
// command that does.
func addReadFlags(cmd *cobra.Command, o *readOpts) {
	cmd.Flags().Int64Var(&o.maxSizeMiB, "max-size", 256, "refuse backups larger than this many MiB")
	cmd.Flags().IntVar(&o.maxComponents, "max-components", defaultMaxComponents, "refuse backups that need more CBOM components than this (memory limit)")
	cmd.Flags().IntVar(&o.maxEvidence, "max-evidence", defaultMaxEvidence, "refuse backups that need more evidence occurrences and warnings than this (memory limit)")
}

// readOpts are the options of the commands that read a backup.
type readOpts struct {
	out                        string
	force, reproducible        bool
	maxSizeMiB                 int64
	maxComponents, maxEvidence int
	noHeader                   bool // FortiOS only
	version                    string
	stdin                      io.Reader // read when the backup argument is "-"
}

// stdinArg is the backup argument that means standard input, and stdinName
// the name such a backup gets in evidence, warnings, and errors.
const (
	stdinArg  = "-"
	stdinName = "stdin"
)

// Default inventory limits, chosen so a backup at them peaks around 2 GB.
// Measured at these values over at least five runs each (SECURITY.md; peak
// memory varies between runs): 33,000 tunnels with phase2 and a pre-shared
// key (99,026 components, 495,000 evidence occurrences) peak at about
// 1.5-2.0 GB, and the most memory per entry we could build, 99,970 tunnels
// with nothing set plus one name repeated, at about 1.8-2.2 GB. A real tunnel (phase1, phase2, pre-shared key) is 3 components
// and about 15 evidence occurrences, so both limits allow about 33,000 such
// tunnels.
const (
	defaultMaxComponents = 100_000
	defaultMaxEvidence   = 500_000
)

// runBuild is the run of a command that writes the CBOM of a backup.
func runBuild(cmd *cobra.Command, in string, read reader, o readOpts) error {
	// An empty -o would otherwise mean "no -o" and write to stdout, which
	// is not what someone who typed -o asked for.
	if cmd.Flags().Changed("output") && o.out == "" {
		return errors.New("-o/--output needs a file name; leave it out to write the CBOM to stdout")
	}
	// -o - means stdout, as for the input.
	if o.out == stdinArg {
		o.out = ""
	}
	o.stdin = cmd.InOrStdin()
	b, err := buildCBOM(cmd.Context(), in, read, o)
	if err != nil {
		return err
	}
	b.printWarnings(cmd.ErrOrStderr())
	return writeResult(cmd.OutOrStdout(), o.out, b.data, o.force)
}

// builtCBOM is a CBOM made in memory from a backup.
type builtCBOM struct {
	data      []byte            // the CBOM, as JSON
	name      string            // the backup's file name, as in evidence
	backupSum [sha256.Size]byte // SHA-256 of the backup
	warnings  []model.Warning   // each once, in order
}

func (b *builtCBOM) printWarnings(w io.Writer) {
	for _, wr := range b.warnings {
		printWarning(w, b.name, wr)
	}
}

// buildCBOM reads a backup and makes its CBOM. It checks first that o.out
// can be written, so a run that could not save its result fails at once.
func buildCBOM(ctx context.Context, in string, read reader, o readOpts) (*builtCBOM, error) {
	if o.maxSizeMiB <= 0 {
		return nil, fmt.Errorf("--max-size must be a positive number of MiB, got %d", o.maxSizeMiB)
	}
	if o.maxComponents <= 0 || o.maxEvidence <= 0 {
		return nil, fmt.Errorf("--max-components and --max-evidence must be positive, got %d and %d", o.maxComponents, o.maxEvidence)
	}
	// display names the backup in errors, warnings, and evidence.
	display, inPath := in, in
	if in == stdinArg {
		display, inPath = stdinName, ""
	}
	if o.out != "" {
		if err := checkOutput(inPath, o.out, o.force); err != nil {
			return nil, err
		}
	}

	meta := model.Meta{ToolVersion: o.version, Lifecycle: "operations"}
	// now is the reference time for certificate expiry. Under --reproducible
	// it must not be the clock, or the output would change from day to day.
	now := time.Now()
	if o.reproducible {
		created, ok, err := sourceDateEpoch()
		if err != nil {
			return nil, err
		}
		meta.Created, meta.OmitTimestamp = created, !ok
		now = created // zero when SOURCE_DATE_EPOCH is unset: not evaluated
	}

	// The whole backup is read once so the bytes that are hashed for the
	// reproducible serial are exactly the bytes that are parsed.
	var data []byte
	var err error
	if in == stdinArg {
		if o.stdin == nil {
			return nil, errors.New("no standard input to read the backup from")
		}
		data, err = readLimitedFrom(o.stdin, stdinName, o.maxSizeMiB, -1)
	} else {
		data, err = readLimited(in, o.maxSizeMiB)
	}
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if o.reproducible {
		meta.SerialNumber = cdx16.ReproducibleSerial(sum, o.version)
	}

	name := filepath.Base(in)
	if in == stdinArg {
		name = stdinName
	}
	c, err := read(data, name, o)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", display, err)
	}
	// Parser warnings count toward the evidence limit too: a backup can
	// produce one per line. As many as the limit leave no room for any
	// evidence, so that is refused as well ("N or more").
	if len(c.warnings) >= o.maxEvidence {
		return nil, limitErr(display, &model.LimitError{Kind: "evidence", Limit: o.maxEvidence, AtLeast: true})
	}
	inv := model.NewInventory()
	inv.Limits = model.Limits{Components: o.maxComponents, Evidence: o.maxEvidence}
	inv.CountExternalWarnings(len(c.warnings))
	meta.Properties = c.extract(inv, now)
	if err := inv.Exceeded(); err != nil {
		return nil, limitErr(display, err)
	}

	built := &builtCBOM{name: name, backupSum: sum}
	// Extractors share some warnings (e.g. no defaults table); keep each once.
	seen := map[model.Warning]bool{}
	for _, w := range append(append([]model.Warning(nil), c.warnings...), inv.Warnings...) {
		if !seen[w] {
			seen[w] = true
			built.warnings = append(built.warnings, w)
		}
	}

	var buf bytes.Buffer
	if err := (cdx16.Emitter{}).Emit(ctx, &buf, inv, meta); err != nil {
		return nil, fmt.Errorf("writing CBOM: %w", err)
	}
	built.data = buf.Bytes()
	return built, nil
}

// limitErr explains a reached inventory limit. No CBOM is written: the
// inventory stopped growing at the limit, so it would be incomplete.
func limitErr(in string, err error) error {
	return fmt.Errorf("%s: the backup needs %v; no CBOM was written. The limits keep peak memory near 2 GB "+
		"(about 20 KB per component); if the backup is genuine, raise --max-components or --max-evidence", in, err)
}

// readLimited reads the whole backup but refuses one larger than maxMiB, so a
// wrong file (a disk image or a pcap) fails fast instead of being lexed. A
// regular file is checked by size before reading; anything else (a pipe) is
// read through a limit. The error never includes file content.
func readLimited(path string, maxMiB int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	size := int64(-1)
	if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
		size = fi.Size()
	}
	return readLimitedFrom(f, path, maxMiB, size)
}

// readLimitedFrom reads r, named name in errors, refusing more than maxMiB.
// size is r's length when known (a regular file), so an oversized file is
// refused before reading; -1 for a pipe or standard input, which are read
// through a limit.
func readLimitedFrom(r io.Reader, name string, maxMiB, size int64) ([]byte, error) {
	// maxMiB << 20 overflows for values above about 8 EiB; such a limit is
	// larger than any file, so it means no limit. One byte of headroom keeps
	// the limit+1 below from overflowing too.
	limit := int64(math.MaxInt64 - 1)
	if maxMiB <= (math.MaxInt64-1)>>20 {
		limit = maxMiB << 20
	}
	tooBig := fmt.Errorf("%s is larger than --max-size (%d MiB)", name, maxMiB)
	if size > limit {
		return nil, tooBig
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, tooBig
	}
	return data, nil
}

// sourceDateEpoch reads SOURCE_DATE_EPOCH (reproducible-builds.org). ok is
// false when it is unset or empty; a malformed value is an error, as the
// spec asks.
func sourceDateEpoch() (t time.Time, ok bool, err error) {
	v := os.Getenv("SOURCE_DATE_EPOCH")
	if v == "" {
		return time.Time{}, false, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return time.Time{}, false, fmt.Errorf("SOURCE_DATE_EPOCH=%q is not a non-negative integer number of seconds", v)
	}
	return time.Unix(n, 0).UTC(), true, nil
}

// printWarning writes one warning line. Warning messages are built by the
// lexer, tree, and extractors without secret values; the file name, message,
// and code are passed through terminalSafe, since names in a message come
// from the backup.
func printWarning(w io.Writer, file string, wr model.Warning) {
	file, msg, code := terminalSafe(file), terminalSafe(wr.Message), terminalSafe(wr.Code)
	if wr.Ev.Line > 0 {
		fmt.Fprintf(w, "%s:%d: warning: %s [%s]\n", file, wr.Ev.Line, msg, code)
		return
	}
	fmt.Fprintf(w, "%s: warning: %s [%s]\n", file, msg, code)
}
