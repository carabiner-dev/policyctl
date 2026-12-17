// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/carabiner-dev/vcslocator"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/policy"
	api "github.com/policylabs/policy/api/v1"
	"github.com/spf13/cobra"
	"golang.org/x/term"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	outputFormatTable = "table"
	outputFormatJSON  = "json"
)

const (
	defaultTerminalWidth = 100
	shortCommitLen       = 9
)

func addCheckUpdate(parentCmd *cobra.Command) {
	var format string
	cmd := &cobra.Command{
		Short:         "check policy references for available updates",
		Use:           "check-update [flags] <location> [<location>...]",
		Example:       fmt.Sprintf("  %s check-update ./policies", appname),
		SilenceUsage:  false,
		SilenceErrors: true,
		Long: `Check one or more policy source locations for external references
that have updates available.

Each location may be a policy file, a directory containing policies, or a
VCS locator (e.g. git+https://github.com/org/repo@ref#path). Directory
locations are walked and every policy, policy set, or policy group file
discovered is inspected for external references.

For every reference, the upstream repository is queried for the latest
commit of the branch or tag it names, or of the default branch. Both
versions of the policy are compiled and compared, so a change in a policy
it references counts, and a commit that left the policy as it was does
not. Every update is reported with the commits and what changed between
them.

A compiled policy is checked against the source it was compiled from, when
it was compiled from a repository (see the compile command).

References that cannot be checked are reported too, and the command exits
with an error after listing the updates of the rest.`,
		PersistentPreRunE: initLogging,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return fmt.Errorf("at least one location is required")
			}
			cmd.SilenceUsage = true

			updates, unchecked, err := checkUpdates(policy.NewUpdater(), args)
			if err != nil {
				return err
			}

			switch format {
			case outputFormatJSON:
				if err := writeUpdatesJSON(cmd.OutOrStdout(), updates, unchecked); err != nil {
					return err
				}
			case outputFormatTable, "":
				if len(updates) == 0 {
					fmt.Fprintln(cmd.ErrOrStderr(), "no policy references have updates available") //nolint:errcheck // not actionable
				} else {
					printUpdatesTable(cmd.OutOrStdout(), updates)
				}
				printUnchecked(cmd.ErrOrStderr(), unchecked)
			default:
				return fmt.Errorf("unknown format %q (use table or json)", format)
			}
			return uncheckedError(unchecked)
		},
	}
	cmd.Flags().StringVarP(&format, "format", "f", outputFormatTable, "output format: table, json")
	parentCmd.AddCommand(cmd)
}

// checkUpdates looks for the updates of the locations and returns them with
// the references that could not be checked. The error is for the failures
// that leave nothing to report.
func checkUpdates(u *policy.Updater, locations []string) (map[string][]*policy.RefUpdate, policy.RefCheckErrors, error) {
	updates, err := u.CheckUpdates(locations...)
	var unchecked policy.RefCheckErrors
	if err != nil && !errors.As(err, &unchecked) {
		return nil, nil, err
	}
	return updates, unchecked, nil
}

// uncheckedError is the error a command ends with when there are references
// it could not check, nil when there are none.
func uncheckedError(unchecked policy.RefCheckErrors) error {
	switch len(unchecked) {
	case 0:
		return nil
	case 1:
		return errors.New("1 reference could not be checked for updates")
	default:
		return fmt.Errorf("%d references could not be checked for updates", len(unchecked))
	}
}

func printUnchecked(out io.Writer, unchecked policy.RefCheckErrors) {
	for _, e := range unchecked {
		fmt.Fprintf(out, "not checked: %v\n", e) //nolint:errcheck // not actionable
	}
}

// updatePlan is the JSON shape emitted by --format=json. It is intended
// to be stable enough to be re-ingested as a plan for a future apply
// command (similar to terraform plan output).
type updatePlan struct {
	Version int                    `json:"version"`
	Files   map[string][]planEntry `json:"files"`
	// Unchecked are the references that could not be checked. Applying the
	// plan ignores them.
	Unchecked []planFailure `json:"unchecked,omitempty"`
}

type planEntry struct {
	Old json.RawMessage `json:"old"`
	New json.RawMessage `json:"new"`
	// Compiled is set when the file is a compiled policy and the references
	// are to its source.
	Compiled bool `json:"compiled,omitempty"`
	// Changes are what changed in the policy between the two versions.
	Changes []*policy.Change `json:"changes,omitempty"`
}

type planFailure struct {
	File      string `json:"file"`
	Reference string `json:"reference"`
	Error     string `json:"error"`
}

func writeUpdatesJSON(out io.Writer, updates map[string][]*policy.RefUpdate, unchecked policy.RefCheckErrors) error {
	plan := updatePlan{
		Version: 1,
		Files:   map[string][]planEntry{},
	}
	marshaler := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: false}
	for file, refs := range updates {
		entries := make([]planEntry, 0, len(refs))
		for _, r := range refs {
			oldRaw, err := marshaler.Marshal(r.Old)
			if err != nil {
				return fmt.Errorf("marshaling old ref for %s: %w", file, err)
			}
			newRaw, err := marshaler.Marshal(r.New)
			if err != nil {
				return fmt.Errorf("marshaling new ref for %s: %w", file, err)
			}
			entries = append(entries, planEntry{Old: oldRaw, New: newRaw, Compiled: r.Compiled, Changes: r.Changes})
		}
		plan.Files[file] = entries
	}
	for _, e := range unchecked {
		plan.Unchecked = append(plan.Unchecked, planFailure{
			File: e.File, Reference: e.Ref.GetSourceURL(), Error: e.Err.Error(),
		})
	}

	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(plan)
}

func printUpdatesTable(out io.Writer, updates map[string][]*policy.RefUpdate) {
	width := terminalWidth(out)
	// Reserve space for: "| > " (4), " | " between uri and old (3),
	// " | " between old and new (3), " |" trailing (2). Plus one space
	// of padding on each side of each cell (already part of those 3/2
	// separators), so content budget = width - 12.
	const chromeWidth = 12
	const minURIWidth = 20
	uriWidth := width - chromeWidth - 2*shortCommitLen
	if uriWidth < minURIWidth {
		uriWidth = minURIWidth
	}

	rowWidth := chromeWidth + uriWidth + 2*shortCommitLen
	border := strings.Repeat("-", rowWidth)

	p := func(format string, args ...any) {
		fmt.Fprintf(out, format, args...) //nolint:errcheck // stdout write errors are not actionable here
	}
	for i, f := range slices.Sorted(maps.Keys(updates)) {
		if i > 0 {
			p("\n")
		}
		p("%s\n", border)
		p("| %s |\n", padRight(f, rowWidth-4))
		p("%s\n", border)
		for _, u := range updates[f] {
			p("| > %s | %s | %s |\n",
				padRight(trimLeft(bareURI(u.Old.GetSourceURL()), uriWidth), uriWidth),
				padRight(short(refCommit(u.Old)), shortCommitLen),
				padRight(short(refCommit(u.New)), shortCommitLen),
			)
			if u.Compiled {
				p("|     %s |\n", padRight("the file is compiled from this source", rowWidth-8))
			}
			for _, line := range describeUpdate(u) {
				for j, part := range wrapWords(line, rowWidth-10) {
					if j > 0 {
						part = "  " + part
					}
					p("|     %s |\n", padRight(part, rowWidth-8))
				}
			}
		}
		p("%s\n", border)
	}
}

// refCommit returns the commit a reference is at, empty when it names none.
func refCommit(ref *api.PolicyRef) string {
	if comps, err := vcslocator.Locator(ref.GetSourceURL()).Parse(); err == nil && comps.Commit != "" {
		return comps.Commit
	}
	return ref.GetLocation().GetDigest()[string(intoto.AlgorithmGitCommit)]
}

// describeUpdate says what an update changes, a line for each change.
func describeUpdate(u *policy.RefUpdate) []string {
	if len(u.Changes) == 0 {
		if refCommit(u.Old) == "" {
			return []string{"pins the reference, which names no commit"}
		}
		return nil
	}
	lines := make([]string, 0, len(u.Changes))
	for _, c := range u.Changes {
		line := string(c.Action) + " " + elementNames[c.Type]
		if c.ID != "" {
			line += " " + c.ID
		}
		if c.Name != "" {
			line += " (" + c.Name + ")"
		}
		if len(c.In) > 0 {
			line += " in " + strings.Join(c.In, "/")
		}
		if len(c.Fields) > 0 {
			fields := make([]string, 0, len(c.Fields))
			for _, f := range c.Fields {
				fields = append(fields, strings.TrimPrefix(f, "meta."))
			}
			line += ": " + strings.Join(fields, ", ")
		}
		lines = append(lines, line)
	}
	return lines
}

var elementNames = map[policy.ElementType]string{
	policy.ElementPolicySet:   "policy set",
	policy.ElementPolicy:      "policy",
	policy.ElementPolicyGroup: "policy group",
	policy.ElementPolicyBlock: "block",
}

// bareURI strips the pinned commit from a VCS locator (the "@<rev>" before
// the subpath fragment), so the URI that is displayed identifies the
// policy location rather than the old revision.
func bareURI(uri string) string {
	hashIdx := strings.Index(uri, "#")
	prefix, suffix := uri, ""
	if hashIdx >= 0 {
		prefix = uri[:hashIdx]
		suffix = uri[hashIdx:]
	}
	if at := strings.LastIndex(prefix, "@"); at >= 0 {
		// Only trim when the '@' is part of the revision (i.e. after "://").
		if scheme := strings.Index(prefix, "://"); scheme < 0 || at > scheme+3 {
			prefix = prefix[:at]
		}
	}
	return prefix + suffix
}

func short(s string) string {
	if len(s) > shortCommitLen {
		return s[:shortCommitLen]
	}
	return s
}

// trimLeft shortens s from the left with a leading ellipsis so it fits in
// `width` runes.
func trimLeft(s string, width int) string {
	if len(s) <= width {
		return s
	}
	if width <= 3 {
		return s[len(s)-width:]
	}
	return "..." + s[len(s)-(width-3):]
}

// wrapWords breaks s between words into lines that fit in `width` runes. A
// longer word has a line of its own.
func wrapWords(s string, width int) []string {
	var lines []string
	for _, word := range strings.Fields(s) {
		if last := len(lines) - 1; last >= 0 && utf8.RuneCountInString(lines[last]+" "+word) <= width {
			lines[last] += " " + word
			continue
		}
		lines = append(lines, word)
	}
	return lines
}

func padRight(s string, width int) string {
	length := utf8.RuneCountInString(s)
	if length >= width {
		return s
	}
	return s + strings.Repeat(" ", width-length)
}

func terminalWidth(out io.Writer) int {
	f, ok := out.(*os.File)
	if !ok {
		return defaultTerminalWidth
	}
	w, _, err := term.GetSize(int(f.Fd()))
	if err != nil || w <= 0 {
		return defaultTerminalWidth
	}
	return w
}
