// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/carabiner-dev/termtable"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/envelope"
	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/index"
	"github.com/policylabs/policy/options"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/spf13/cobra"
)

const (
	// communityIndexRepository is where the index of the community
	// policies is published and communityIndex the reference read by
	// default.
	communityIndexRepository = "ghcr.io/policylabs/policies/index"
	communityIndex           = communityIndexRepository + ":" + index.TagLatest

	// communityIndexSigner is the identity of the workflow publishing the
	// index of the community policies. Its index is only read when signed
	// by it.
	communityIndexSigner = "sigstore::https://token.actions.githubusercontent.com::https://github.com/policylabs/policies/.github/workflows/index.yaml@refs/heads/main"

	formatTable = "table"
	formatURI   = "uri"

	kindPolicy = "policy"
	kindSet    = "set"
	kindGroup  = "group"
)

// materialKinds maps the kinds named in the command line to those of the
// index.
var materialKinds = map[string]api.MaterialKind{
	kindPolicy: api.MaterialKind_MATERIAL_KIND_POLICY,
	kindSet:    api.MaterialKind_MATERIAL_KIND_POLICY_SET,
	kindGroup:  api.MaterialKind_MATERIAL_KIND_POLICY_GROUP,
}

// kindName returns the name of a kind of material in the command line.
func kindName(kind api.MaterialKind) string {
	for name, k := range materialKinds {
		if k == kind {
			return name
		}
	}
	return "unknown"
}

// indexSourceOptions choose the index a command reads and who is trusted
// to have signed it.
type indexSourceOptions struct {
	index   string
	signers []string
}

func (o *indexSourceOptions) AddFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(
		&o.index, "index", communityIndex, "index to read: an OCI reference or a file",
	)
	cmd.Flags().StringArrayVar(
		&o.signers, "signer", nil, "identity allowed to have signed the index (repeatable). The index of the community policies is always required to be signed by its publisher",
	)
}

// allowedSigners returns the identities the index has to be signed by: the
// ones in the options or, for the index of the community policies, its
// publisher.
func (o *indexSourceOptions) allowedSigners() []string {
	if len(o.signers) > 0 {
		return o.signers
	}
	if o.index == communityIndexRepository ||
		strings.HasPrefix(o.index, communityIndexRepository+":") ||
		strings.HasPrefix(o.index, communityIndexRepository+"@") {
		return []string{communityIndexSigner}
	}
	return nil
}

// open reads the index, from a file when the option names one and from a
// registry otherwise, and reports on stderr what it describes and who
// signed it.
func (o *indexSourceOptions) open(ctx context.Context, stderr io.Writer) (*api.Index, error) {
	var parseOpts []options.OptFn
	if signers := o.allowedSigners(); len(signers) > 0 {
		parseOpts = append(parseOpts, options.WithIdentityString(signers...))
	}

	var idx *api.Index
	var verification attestation.Verification
	data, err := os.ReadFile(o.index)
	switch {
	case err == nil:
		idx, verification, err = index.Parse(data, parseOpts...)
	case errors.Is(err, os.ErrNotExist):
		idx, verification, err = index.Open(ctx, o.index, nil, parseOpts...)
	}
	if err != nil {
		return nil, fmt.Errorf("reading index %s: %w", o.index, err)
	}

	fmt.Fprintln(stderr, indexSummary(idx, verification)) //nolint:errcheck // a status line
	return idx, nil
}

// indexSummary describes an index in a line: where it comes from, how many
// materials it has and who signed it.
func indexSummary(idx *api.Index, verification attestation.Verification) string {
	var b strings.Builder
	fmt.Fprintf(&b, "index of %d policy materials", len(idx.GetEntries()))
	if uri := idx.GetSource().GetUri(); uri != "" {
		fmt.Fprintf(&b, " from %s", strings.TrimPrefix(uri, locatorPrefix))
	}
	if commit := idx.GetSource().GetDigest()["gitCommit"]; commit != "" {
		fmt.Fprintf(&b, " at %.12s", commit)
	}
	if idx.GetDate() != nil {
		fmt.Fprintf(&b, " (%s)", idx.GetDate().AsTime().Format("2006-01-02"))
	}

	signers := []string{}
	if v, ok := verification.(*sapi.Verification); ok {
		for _, id := range v.GetSignature().GetIdentities() {
			signers = append(signers, id.Spec())
		}
	}
	switch {
	case verification == nil:
		b.WriteString(", not signed")
	case len(signers) == 0:
		b.WriteString(", signed")
	default:
		fmt.Fprintf(&b, ", signed by %s", strings.Join(signers, ", "))
	}
	return b.String()
}

type indexSearchOptions struct {
	indexSourceOptions
	types        []string
	exactTypes   bool
	attestations []string
	kinds        []string
	frameworks   []string
	controls     []string
	signed       bool
	format       string
}

func (o *indexSearchOptions) Validate() error {
	errs := []error{}
	for _, k := range o.kinds {
		if _, ok := materialKinds[k]; !ok {
			errs = append(errs, fmt.Errorf("unknown kind %q (use %s, %s or %s)", k, kindPolicy, kindSet, kindGroup))
		}
	}
	switch o.format {
	case formatTable, formatJSON, formatURI:
	default:
		errs = append(errs, fmt.Errorf("unknown format %q (use %s, %s or %s)", o.format, formatTable, formatJSON, formatURI))
	}
	return errors.Join(errs...)
}

func (o *indexSearchOptions) AddFlags(cmd *cobra.Command) {
	o.indexSourceOptions.AddFlags(cmd)
	cmd.Flags().StringArrayVarP(
		&o.types, "type", "t", nil, "predicate type of an attestation to find the materials evaluating it (repeatable). Versions match as in-toto has them: results@v1.6.7 finds what asks for results@v1",
	)
	cmd.Flags().BoolVar(
		&o.exactTypes, "exact-types", false, "match predicate types only when identical",
	)
	cmd.Flags().StringArrayVarP(
		&o.attestations, "attestation", "a", nil, "attestation file to take predicate types from (repeatable)",
	)
	cmd.Flags().StringArrayVarP(
		&o.kinds, "kind", "k", nil, fmt.Sprintf("kind of material: %s, %s or %s (repeatable)", kindPolicy, kindSet, kindGroup),
	)
	cmd.Flags().StringArrayVarP(
		&o.frameworks, "framework", "f", nil, "framework the material checks controls of, by ID (repeatable)",
	)
	cmd.Flags().StringArrayVarP(
		&o.controls, "control", "c", nil, "control the material checks, by its label or the start of it: OSPS-AC-03, OSPS-AC (repeatable)",
	)
	cmd.Flags().BoolVar(
		&o.signed, "signed", false, "only signed materials",
	)
	cmd.Flags().StringVar(
		&o.format, "format", formatTable, fmt.Sprintf("output format: %s, %s or %s (one pinned locator per line)", formatTable, formatJSON, formatURI),
	)
}

func addIndexSearch(parentCmd *cobra.Command) {
	opts := &indexSearchOptions{}
	searchCmd := &cobra.Command{
		Short: "search the index of a collection of policies",
		Use:   "search [flags] [words...]",
		Long: `Search the index of a collection of policy materials.

Lists the policies, policy sets and policy groups of the index that have all
of the words given in their ID, name, description, path or tenet titles and
meet every flag set. Without words or flags it lists everything.

The index of the community policies is read by default
(` + communityIndex + `), and only when signed by the
workflow that publishes it. --index names another one, in a registry or in a
file, and --signer the identities allowed to have signed it.
`,
		Example: fmt.Sprintf(`  # Materials about SBOM authors
  %[1]s index search sbom author

  # What can evaluate this attestation?
  %[1]s index search --attestation scan.intoto.json

  # Policies evaluating SLSA provenance
  %[1]s index search --kind policy --type https://slsa.dev/provenance/v1

  # Locators of what checks the OSPS vulnerability management controls
  %[1]s index search --control OSPS-VM --format uri`, appname),
		SilenceErrors:     true,
		PersistentPreRunE: initLogging,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := opts.Validate(); err != nil {
				return err
			}
			cmd.SilenceUsage = true
			return runIndexSearch(cmd.Context(), opts, args, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	opts.AddFlags(searchCmd)
	parentCmd.AddCommand(searchCmd)
}

func runIndexSearch(ctx context.Context, opts *indexSearchOptions, words []string, stdout, stderr io.Writer) error {
	query, err := opts.query(words)
	if err != nil {
		return err
	}
	idx, err := opts.open(ctx, stderr)
	if err != nil {
		return err
	}

	found := index.Search(idx, query)
	if len(opts.controls) > 0 {
		found = filterByControl(found, opts.controls)
	}

	switch opts.format {
	case formatJSON:
		return writeEntriesJSON(stdout, found)
	case formatURI:
		for _, e := range found {
			if _, err := fmt.Fprintln(stdout, entryLocator(e)); err != nil {
				return err
			}
		}
		return nil
	default:
		return writeEntriesTable(stdout, found, 0)
	}
}

// query builds the index query of the options and the words to search.
func (o *indexSearchOptions) query(words []string) (*index.Query, error) {
	q := &index.Query{
		Text:       strings.Join(words, " "),
		ExactTypes: o.exactTypes,
		Frameworks: o.frameworks,
	}
	for _, k := range o.kinds {
		q.Kinds = append(q.Kinds, materialKinds[k])
	}
	for _, t := range o.types {
		q.PredicateTypes = append(q.PredicateTypes, attestation.PredicateType(t))
	}
	if o.signed {
		signed := true
		q.Signed = &signed
	}

	if len(o.attestations) > 0 {
		envelopes, err := envelope.Parsers.ParseFiles(o.attestations)
		if err != nil {
			return nil, fmt.Errorf("reading attestations: %w", err)
		}
		for _, env := range envelopes {
			if env.GetStatement() == nil || env.GetStatement().GetPredicateType() == "" {
				continue
			}
			q.PredicateTypes = append(q.PredicateTypes, env.GetStatement().GetPredicateType())
		}
		if len(q.PredicateTypes) == 0 {
			return nil, errors.New("no predicate types found in the attestations")
		}
	}
	return q, nil
}

// filterByControl keeps the entries checking a control whose label is one
// of those given or starts with one of them, up to a separator: OSPS-AC
// selects OSPS-AC-03. Case is not significant.
func filterByControl(entries []*api.IndexEntry, labels []string) []*api.IndexEntry {
	kept := []*api.IndexEntry{}
	for _, e := range entries {
		if entryHasControl(e, labels) {
			kept = append(kept, e)
		}
	}
	return kept
}

func entryHasControl(e *api.IndexEntry, labels []string) bool {
	for _, c := range e.GetControls() {
		label := strings.ToLower(c.Label())
		if label == "" {
			continue
		}
		for _, want := range labels {
			want = strings.ToLower(strings.TrimSuffix(want, "-"))
			if want != "" && (label == want || strings.HasPrefix(label, want+"-")) {
				return true
			}
		}
	}
	return false
}

// entryLocator returns where to fetch the material of an entry from: its
// pinned locator or, in an index without a source, its path.
func entryLocator(e *api.IndexEntry) string {
	if uri := e.GetLocation().GetUri(); uri != "" {
		return uri
	}
	return e.GetPath()
}

// writeEntriesTable lists entries in a table, a line per entry. termtable
// sizes it to the terminal and shortens the names and the paths that do
// not fit; the kinds and the IDs are always whole. A width other than zero
// sets the width of the table instead.
func writeEntriesTable(w io.Writer, entries []*api.IndexEntry, width int) error {
	if len(entries) == 0 {
		_, err := fmt.Fprintln(w, "No policy materials found.")
		return err
	}

	tableOpts := []termtable.TableOption{
		termtable.WithTableStyle("border: none"),
		termtable.WithMaxWidthPercent(100),
	}
	if width > 0 {
		tableOpts = append(tableOpts, termtable.WithTargetWidth(width), termtable.WithMaxWidth(width))
	}
	t := termtable.NewTable(tableOpts...)

	header := t.AddHeader(termtable.WithRowBorderBottom(termtable.BorderEdgeSolid))
	for _, title := range []string{"KIND", "ID", "NAME", "PATH"} {
		header.AddCell(termtable.WithContent(title), termtable.WithBold())
	}

	// Cells are single lines that termtable shortens when the table does
	// not fit. The widest kind, ID, name and path are the hints it sizes
	// the columns with.
	widest := make([]int, 4)
	for _, e := range entries {
		cells := []string{kindName(e.GetKind()), e.GetId(), e.GetName(), e.GetPath()}
		row := t.AddRow()
		for i, content := range cells {
			widest[i] = max(widest[i], utf8.RuneCountInString(content))
			opts := []termtable.CellOption{termtable.WithContent(content), termtable.WithSingleLine()}
			if i == 3 {
				// A path is told apart by its ends: the directory and the file
				opts = append(opts, termtable.WithTrimPosition(termtable.TrimMiddle))
			}
			row.AddCell(opts...)
		}
	}

	// The kind and the ID are what a result is picked by: never
	// shortened. The name and the path share the rest in proportion to
	// what each needs.
	t.Column(0).SetMin(widest[0]).SetWeight(0)
	t.Column(1).SetMin(widest[1]).SetWeight(0)
	t.Column(2).SetWeight(float64(widest[2]))
	t.Column(3).SetWeight(float64(widest[3]))

	_, err := t.WriteTo(w)
	return err
}

// writeEntriesJSON writes entries as a JSON array.
func writeEntriesJSON(w io.Writer, entries []*api.IndexEntry) error {
	items := make([]json.RawMessage, 0, len(entries))
	for _, e := range entries {
		data, err := marshalStable(e)
		if err != nil {
			return fmt.Errorf("marshaling entry %s: %w", e.GetPath(), err)
		}
		items = append(items, data)
	}
	var out bytes.Buffer
	raw, err := json.Marshal(items)
	if err != nil {
		return fmt.Errorf("marshaling entries: %w", err)
	}
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return fmt.Errorf("indenting entries: %w", err)
	}
	out.WriteByte('\n')
	_, err = w.Write(out.Bytes())
	return err
}

type indexShowOptions struct {
	indexSourceOptions
	format string
}

func (o *indexShowOptions) Validate() error {
	switch o.format {
	case formatText, formatJSON:
		return nil
	default:
		return fmt.Errorf("unknown format %q (use %s or %s)", o.format, formatText, formatJSON)
	}
}

func (o *indexShowOptions) AddFlags(cmd *cobra.Command) {
	o.indexSourceOptions.AddFlags(cmd)
	cmd.Flags().StringVar(
		&o.format, "format", formatText, fmt.Sprintf("output format: %s or %s", formatText, formatJSON),
	)
}

const formatText = "text"

func addIndexShow(parentCmd *cobra.Command) {
	opts := &indexShowOptions{}
	showCmd := &cobra.Command{
		Short: "show what the index says about a policy material",
		Use:   "show [flags] ID|path",
		Long: `Show what the index of a collection says about one policy material.

The material is named by its ID or by its path in the collection, as "index
search" lists them. The output has what is needed to use it: the predicate
types it evaluates, the context values it reads, the materials it pulls in
and those using it, and the locator to reference it at the indexed commit.

The index is chosen as in "index search".
`,
		Example: fmt.Sprintf(`  %[1]s index show slsa-builder-id
  %[1]s index show groups/osps-baseline/osps-vm-05.json`, appname),
		Args:              cobra.ExactArgs(1),
		SilenceErrors:     true,
		PersistentPreRunE: initLogging,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := opts.Validate(); err != nil {
				return err
			}
			cmd.SilenceUsage = true
			return runIndexShow(cmd.Context(), opts, args[0], cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	opts.AddFlags(showCmd)
	parentCmd.AddCommand(showCmd)
}

func runIndexShow(ctx context.Context, opts *indexShowOptions, name string, stdout, stderr io.Writer) error {
	idx, err := opts.open(ctx, stderr)
	if err != nil {
		return err
	}

	entry := index.EntryByPath(idx, name)
	if entry == nil {
		found := index.EntriesByID(idx, name)
		switch len(found) {
		case 0:
			return fmt.Errorf("no policy material with ID or path %q in the index", name)
		case 1:
			entry = found[0]
		default:
			paths := make([]string, 0, len(found))
			for _, e := range found {
				paths = append(paths, e.GetPath())
			}
			return fmt.Errorf("%d policy materials have the ID %q, name one by its path:\n  %s", len(found), name, strings.Join(paths, "\n  "))
		}
	}

	if opts.format == formatJSON {
		data, err := marshalStable(entry)
		if err != nil {
			return fmt.Errorf("marshaling entry: %w", err)
		}
		_, err = stdout.Write(append(data, '\n'))
		return err
	}
	_, err = io.WriteString(stdout, entryText(entry))
	return err
}

// entryText describes an entry of the index for a person to read.
func entryText(e *api.IndexEntry) string {
	var b strings.Builder
	field := func(name, value string) {
		if value != "" {
			fmt.Fprintf(&b, "%-14s %s\n", name+":", value)
		}
	}
	list := func(name string, values []string) {
		if len(values) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n%s:\n", name)
		for _, v := range values {
			fmt.Fprintf(&b, "  %s\n", v)
		}
	}

	field("ID", e.GetId())
	field("Kind", kindName(e.GetKind()))
	field("Name", e.GetName())
	if e.GetVersion() != 0 {
		field("Version", fmt.Sprintf("%d", e.GetVersion()))
	}
	field("Path", e.GetPath())
	field("Documentation", e.GetDocumentation())
	field("Locator", e.GetLocation().GetUri())
	field("SHA-256", e.GetLocation().GetDigest()["sha256"])
	if e.GetExpiration() != nil {
		field("Expires", e.GetExpiration().AsTime().Format("2006-01-02"))
	}
	if e.GetSigned() {
		signers := make([]string, 0, len(e.GetSigners()))
		for _, id := range e.GetSigners() {
			signers = append(signers, id.Spec())
		}
		field("Signed", "yes "+strings.Join(signers, ", "))
	}
	if e.GetPinsIdentities() {
		field("Evidence", "must be signed by the identities the material names")
	}

	if e.GetDescription() != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimSpace(e.GetDescription()))
	}

	list("Predicate types", e.GetPredicateTypes())
	list("Chain predicate types", e.GetChainTypes())

	controls := make([]string, 0, len(e.GetControls()))
	for _, c := range e.GetControls() {
		label := c.Label()
		if c.GetTitle() != "" {
			label += "  " + c.GetTitle()
		}
		controls = append(controls, label)
	}
	list("Controls", controls)

	names := make([]string, 0, len(e.GetContext()))
	for name := range e.GetContext() {
		names = append(names, name)
	}
	sort.Strings(names)
	values := make([]string, 0, len(names))
	for _, name := range names {
		values = append(values, contextText(name, e.GetContext()[name]))
	}
	list("Context values", values)

	list("Transformers", e.GetTransformers())
	list("Runtimes", e.GetRuntimes())

	uses := make([]string, 0, len(e.GetUses()))
	for _, ref := range e.GetUses() {
		target := ref.GetPath()
		if target == "" {
			target = ref.GetUri()
		}
		uses = append(uses, strings.TrimSpace(ref.GetId()+"  "+target))
	}
	list("Uses", uses)
	list("Used by", e.GetUsedBy())
	return b.String()
}

// contextText describes a context value: its name and type, whether it is
// required or its default, and its description.
func contextText(name string, val *api.ContextVal) string {
	text := name
	if val.GetType() != "" {
		text += " (" + val.GetType() + ")"
	}
	switch {
	case val.GetRequired():
		text += ", required"
	case val.GetDefault() != nil:
		if data, err := json.Marshal(val.GetDefault().AsInterface()); err == nil {
			text += ", default " + string(data)
		}
	}
	if val.GetDescription() != "" {
		text += ": " + val.GetDescription()
	}
	return text
}
