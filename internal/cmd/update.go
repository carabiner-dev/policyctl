// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/policylabs/policy"
	api "github.com/policylabs/policy/api/v1"
	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
)

func addUpdate(parentCmd *cobra.Command) {
	var (
		fromJSON string
		force    bool
	)
	updateCmd := &cobra.Command{
		Short: "update policy references to their latest versions",
		Use:   "update [flags] <location> [<location>...]",
		Long: `Resolve each location as a policy file or a directory of policies,
look up updates for every external reference, and patch the matching
policy source files in place.

Only filesystem locations are supported: remote (VCS locator) locations
are skipped.

The available updates are displayed with what changes in each policy, and
the user is asked to confirm before anything is written. Use --force to
skip the prompt and apply updates directly.

A policy compiled from a repository is replaced with what the new version
of its source compiles to. It is left as it is, with an error, when it is
signed or when it is not what its source compiled to, as it would lose its
signature or what was edited in it.

A reference that cannot be checked does not keep the others from being
updated. It is reported and the command exits with an error.

When --from-json is provided, updates are read from the given plan file
instead of being computed from scratch. The plan file is the JSON
document produced by 'policyctl check-update --format=json'; no remote
calls are made in this mode.

The patch rewrites old URIs, download locations, and digest values in
place so that the resulting diff against the original file is limited to
the strings that actually changed.`,
		Example:           fmt.Sprintf(`  %s update ./policies`, appname),
		SilenceUsage:      false,
		SilenceErrors:     true,
		PersistentPreRunE: initLogging,
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			switch {
			case fromJSON != "":
				if len(args) > 0 {
					return fmt.Errorf("--from-json cannot be combined with positional locations")
				}
				updates, err := loadPlanFile(fromJSON)
				if err != nil {
					return err
				}
				return applyUpdates(cmd, updates, force)
			case len(args) == 0:
				return fmt.Errorf("at least one location is required (or use --from-json)")
			}

			locations := localLocations(cmd.ErrOrStderr(), args)
			if len(locations) == 0 {
				return errors.New("no files or directories to update")
			}
			updates, unchecked, err := checkUpdates(policy.NewUpdater(), locations)
			if err != nil {
				return err
			}
			printUnchecked(cmd.ErrOrStderr(), unchecked)
			return errors.Join(applyUpdates(cmd, updates, force), uncheckedError(unchecked))
		},
	}
	updateCmd.Flags().StringVar(
		&fromJSON, "from-json", "",
		"apply updates from a plan file produced by 'check-update --format=json'",
	)
	updateCmd.Flags().BoolVar(
		&force, "force", false,
		"skip the confirmation prompt",
	)
	parentCmd.AddCommand(updateCmd)
}

// localLocations returns the locations that are files or directories. The
// rest cannot be patched and are skipped.
func localLocations(errOut io.Writer, locations []string) []string {
	local := make([]string, 0, len(locations))
	for _, l := range locations {
		if _, err := os.Stat(l); err != nil {
			fmt.Fprintf(errOut, "skipping %s: not a file or directory\n", l) //nolint:errcheck // not actionable
			continue
		}
		local = append(local, l)
	}
	return local
}

// applyUpdates shows the updates and patches the files, once the user
// confirms it unless force is set.
func applyUpdates(cmd *cobra.Command, updates map[string][]*policy.RefUpdate, force bool) error {
	if len(updates) == 0 {
		fmt.Fprintln(cmd.ErrOrStderr(), "no policy references have updates available") //nolint:errcheck // not actionable
		return nil
	}
	printUpdatesTable(cmd.OutOrStdout(), updates)
	if !force && !confirm("Apply these updates?") {
		fmt.Fprintln(cmd.ErrOrStderr(), "aborted; no files were modified") //nolint:errcheck // not actionable
		return nil
	}
	applied, err := policy.NewUpdater().ApplyUpdates(updates)
	reportApplied(cmd.OutOrStdout(), applied)
	return err
}

func reportApplied(out io.Writer, applied map[string][]*policy.RefUpdate) {
	for _, f := range slices.Sorted(maps.Keys(applied)) {
		what := fmt.Sprintf("%d reference(s)", len(applied[f]))
		if applied[f][0].Compiled {
			what = "compiled again from its source"
		}
		fmt.Fprintf(out, "updated %s (%s)\n", f, what) //nolint:errcheck // not actionable
	}
}

func confirm(prompt string) bool {
	fmt.Fprintf(os.Stderr, "%s [y/N]: ", prompt)
	r := bufio.NewReader(os.Stdin)
	line, err := r.ReadString('\n')
	if err != nil {
		return false
	}
	line = strings.TrimSpace(strings.ToLower(line))
	return line == "y" || line == "yes"
}

// loadPlanFile decodes the JSON plan produced by check-update into the
// map shape accepted by Updater.ApplyUpdates.
func loadPlanFile(path string) (map[string][]*policy.RefUpdate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading plan file: %w", err)
	}

	var plan updatePlan
	if err := json.Unmarshal(data, &plan); err != nil {
		return nil, fmt.Errorf("decoding plan file: %w", err)
	}

	out := map[string][]*policy.RefUpdate{}
	for file, entries := range plan.Files {
		refs := make([]*policy.RefUpdate, 0, len(entries))
		for i, e := range entries {
			oldRef := &api.PolicyRef{}
			if err := protojson.Unmarshal(e.Old, oldRef); err != nil {
				return nil, fmt.Errorf("decoding old ref %d for %s: %w", i, file, err)
			}
			newRef := &api.PolicyRef{}
			if err := protojson.Unmarshal(e.New, newRef); err != nil {
				return nil, fmt.Errorf("decoding new ref %d for %s: %w", i, file, err)
			}
			refs = append(refs, &policy.RefUpdate{Old: oldRef, New: newRef, Compiled: e.Compiled, Changes: e.Changes})
		}
		out[file] = refs
	}
	return out, nil
}
