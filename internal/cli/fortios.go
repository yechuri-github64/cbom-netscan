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
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/yechuri-github64/cbom-netscan/pkg/emit/cdx16"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/certs"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/coverage"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/global"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/ipsec"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/sslvpn"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/lexer"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/tree"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

func newFortiOSCmd(version string) *cobra.Command {
	var o fortiosOpts
	o.version = version

	cmd := &cobra.Command{
		Use:   "fortios <backup.conf | ->",
		Short: "Build a CBOM from a FortiOS configuration backup",
		Long: `Reads a FortiOS standard configuration backup (the text file that starts with
#config-version=) and writes a CycloneDX 1.6 CBOM. With - as the backup, it
is read from standard input (the same --max-size applies).

Encrypted backups, YAML exports, and other files are rejected. Warnings, for
example about fields reported as unknown, go to stderr; they never contain
secret values. The exit status is non-zero if the backup cannot be parsed or
the output cannot be written.

Evidence in the CBOM records the backup's file name, not its full path, so
the output does not depend on where the command is run. A backup read from
standard input is named "stdin".

By default every run gets a new random serialNumber and the current time, as
CycloneDX expects. With --reproducible the serialNumber is a UUIDv5 derived
from the SHA-256 of the backup and the tool version, and the timestamp comes
from SOURCE_DATE_EPOCH when set and is omitted otherwise, so two runs on the
same backup produce byte-identical output.

With --no-header it also reads FortiOS CLI output that has no
#config-version= header, such as that of show full-configuration with
paging off. Every setting is explicit there, but the model and firmware
version are unknown: no defaults table applies, so a setting missing from
the output is reported as unknown, and a no-header warning says so. The
first non-blank line must open a config block; remove any prompt or
command line before it. A pager line (--More--) or prompt inside the output
stops the parse at its line, so turn paging off first. Save the file as
UTF-8.

Certificates are checked for expiry against the current time, or under
--reproducible against SOURCE_DATE_EPOCH; with --reproducible and no
SOURCE_DATE_EPOCH, expiry is recorded as not evaluated.

The CBOM holds no secret values but is confidential infrastructure data: it
names tunnels and certificates and shows which weak or quantum-vulnerable
algorithms are enabled where. Files written with -o are created with mode
0600; output written to stdout is not protected that way, so a shell
redirection creates the file with your umask's permissions. The CBOM
inventories what the configuration says; it is not a compliance
certification.`,
		Example: `  cbom-netscan fortios fw01.conf -o fw01.cdx.json   # file readable by you only
  cbom-netscan fortios fw01.conf | jq .              # stdout, e.g. into another tool
  gunzip -c fw01.conf.gz | cbom-netscan fortios -    # backup from stdin`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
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
			return runFortiOS(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], o)
		},
	}
	cmd.Flags().StringVarP(&o.out, "output", "o", "", "write the CBOM to this file instead of stdout (- means stdout)")
	cmd.Flags().BoolVar(&o.force, "force", false, "overwrite the output file if it already exists")
	cmd.Flags().BoolVar(&o.reproducible, "reproducible", false, "derive serialNumber from the input and tool version; timestamp from SOURCE_DATE_EPOCH or omitted")
	addReadFlags(cmd, &o)
	return cmd
}

// addReadFlags adds the flags for reading a backup, the same for every
// command that does.
func addReadFlags(cmd *cobra.Command, o *fortiosOpts) {
	cmd.Flags().Int64Var(&o.maxSizeMiB, "max-size", 256, "refuse backups larger than this many MiB")
	cmd.Flags().IntVar(&o.maxComponents, "max-components", defaultMaxComponents, "refuse backups that need more CBOM components than this (memory limit)")
	cmd.Flags().IntVar(&o.maxEvidence, "max-evidence", defaultMaxEvidence, "refuse backups that need more evidence occurrences and warnings than this (memory limit)")
	cmd.Flags().BoolVar(&o.noHeader, "no-header", false, "also read CLI output without the #config-version= header, such as show full-configuration (firmware version then unknown)")
}

type fortiosOpts struct {
	out                        string
	force, reproducible        bool
	maxSizeMiB                 int64
	maxComponents, maxEvidence int
	noHeader                   bool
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

func runFortiOS(ctx context.Context, stdout, stderr io.Writer, in string, o fortiosOpts) error {
	b, err := buildCBOM(ctx, in, o)
	if err != nil {
		return err
	}
	b.printWarnings(stderr)
	return writeResult(stdout, o.out, b.data, o.force)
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
func buildCBOM(ctx context.Context, in string, o fortiosOpts) (*builtCBOM, error) {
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

	tr, err := tree.ParseWithOptions(bytes.NewReader(data), lexer.Options{NoHeader: o.noHeader})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", display, err)
	}
	// A header with no config block would give a CBOM made only of firmware
	// defaults, which reads like a real device's inventory. A real FortiOS
	// backup always has config blocks, so this is a truncated or wrong file.
	if !hasConfig(tr) {
		return nil, fmt.Errorf("%s: the backup has a header but no configuration (no config blocks); no CBOM was written. "+
			"A FortiOS backup always has some, so the file is probably truncated or not the backup you meant", display)
	}

	name := filepath.Base(in)
	if in == stdinArg {
		name = stdinName
	}
	// Parser warnings count toward the evidence limit too: a backup can
	// produce one per line. As many as the limit leave no room for any
	// evidence, so that is refused as well ("N or more").
	if len(tr.Warnings) >= o.maxEvidence {
		return nil, limitErr(display, &model.LimitError{Kind: "evidence", Limit: o.maxEvidence, AtLeast: true})
	}
	inv := model.NewInventory()
	inv.Limits = model.Limits{Components: o.maxComponents, Evidence: o.maxEvidence}
	inv.CountExternalWarnings(len(tr.Warnings))
	global.Extract(tr, name, inv)
	certs.Extract(tr, name, inv, now)
	ipsec.Extract(tr, name, inv)
	sslvpn.Extract(tr, name, inv)
	cov := coverage.Check(tr)
	if w := cov.Warning(name); w != nil {
		inv.AddWarning(*w)
	}
	if w := cov.EmptyWarning(name); w != nil {
		inv.AddWarning(*w)
	}
	// Checked after the last additions, the coverage warnings, so it is
	// counted like every other warning.
	if err := inv.Exceeded(); err != nil {
		return nil, limitErr(display, err)
	}
	meta.Properties = cov.Metadata(tr)

	built := &builtCBOM{name: name, backupSum: sum}
	// Extractors share some warnings (e.g. no defaults table); keep each once.
	seen := map[model.Warning]bool{}
	for _, w := range append(append([]model.Warning(nil), tr.Warnings...), inv.Warnings...) {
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

// hasConfig reports whether the backup has at least one config block in any
// scope.
func hasConfig(tr *tree.Tree) bool {
	for _, s := range tr.Scopes() {
		if len(tr.Roots(s)) > 0 {
			return true
		}
	}
	return false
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

// checkOutput fails early, before any parsing, when the output would replace
// the input backup or an existing file without --force.
func checkOutput(in, out string, force bool) error {
	outInfo, err := os.Stat(out)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if inInfo, err := os.Stat(in); err == nil && os.SameFile(inInfo, outInfo) {
		return fmt.Errorf("output file %s is the input backup; refusing to overwrite it", out)
	}
	if !force {
		return fmt.Errorf("output file %s already exists; use --force to overwrite it", out)
	}
	return nil
}

// outputMode is the permission for CBOM files: a CBOM describes a device's
// crypto, certificates, and VPN tunnels, so it is readable by its owner only.
const outputMode = 0o600

// writeOutput writes data to path with mode 0600. Without force the file is
// created with O_EXCL, so a file (or symlink) that appeared after
// checkOutput is still not replaced. With force, see replaceFile.
func writeOutput(path string, data []byte, force bool) error {
	if force {
		return replaceFile(path, data)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, outputMode)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("output file %s already exists; use --force to overwrite it", path)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// replaceFile writes data to a new temporary file (mode 0600) in path's
// directory, syncs it, and renames it over path. On Linux and macOS the
// rename is atomic (readers see the old file or the complete new one), and
// the directory is synced afterwards so the rename survives a crash. On
// Windows, where a rename over an existing file is not guaranteed atomic
// and a directory cannot be synced, it is best-effort. Either way a failed
// write leaves the old file as it was, and a symlink at path is replaced by
// the new file, not followed, so --force cannot be used to overwrite
// whatever it points to.
func replaceFile(path string, data []byte) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(outputMode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDirAfterRename(filepath.Dir(path))
}

// syncDirAfterRename is syncDir; tests replace it to check that it runs, on
// the right directory, after the rename.
var syncDirAfterRename = syncDir

// syncDir flushes a directory's entries to disk, so a rename in it is
// durable. Windows cannot open a directory for syncing, so it is skipped
// there, as are file systems that do not support syncing a directory.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EINVAL) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("output written, but syncing its directory failed: %w", err)
	}
	return nil
}
