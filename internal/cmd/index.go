// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/index"
	"github.com/policylabs/signer"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

const locatorPrefix = "git+"

type indexBuildOptions struct {
	outputFile string
	push       string
	repoURL    string
	only       []string
	exclude    []string
	sign       bool
	bare       bool
}

func (o *indexBuildOptions) Validate() error {
	errs := []error{}
	if o.sign && o.bare {
		errs = append(errs, errors.New("--sign and --bare cannot be used together: only a statement can be signed"))
	}
	if o.push != "" {
		_, tag, err := splitPushReference(o.push)
		if err != nil {
			errs = append(errs, err)
		}
		// Without a tag the index goes under the commit and latest,
		// which are those of the index of the whole collection.
		if err == nil && tag == "" && len(o.only) > 0 {
			errs = append(errs, errors.New("--only needs --push to name a tag: the index of a part of the collection is not to take the place of the index of all of it"))
		}
	}
	return errors.Join(errs...)
}

func (o *indexBuildOptions) AddFlags(cmd *cobra.Command) {
	cmd.Flags().StringVarP(
		&o.outputFile, "output", "o", "", "file to write the index to (default: stdout, unless pushing)",
	)
	cmd.Flags().StringVar(
		&o.push, "push", "", "OCI repository to push the index to (e.g. ghcr.io/org/policies/index), tagged with the commit and, at the head of the default branch, latest. Name a tag to push only that one",
	)
	cmd.Flags().StringVar(
		&o.repoURL, "repo-url", "", "URL of the repository of the collection (default: the origin remote)",
	)
	cmd.Flags().StringArrayVar(
		&o.only, "only", nil, "directory or file to limit the index to, relative to the collection root (repeatable)",
	)
	cmd.Flags().StringArrayVar(
		&o.exclude, "exclude", nil, "pattern of files to leave out, relative to the collection root. One that ends in a slash is of directories, left out with all there is under them (repeatable)",
	)
	cmd.Flags().BoolVar(
		&o.sign, "sign", false, "sign the index with sigstore",
	)
	cmd.Flags().BoolVar(
		&o.bare, "bare", false, "write the index alone, not wrapped in an in-toto statement",
	)
}

func addIndex(parentCmd *cobra.Command) {
	indexCmd := &cobra.Command{
		Short: "work with indexes of policy collections",
		Use:   "index",
	}
	addIndexBuild(indexCmd)
	addIndexSearch(indexCmd)
	addIndexShow(indexCmd)
	parentCmd.AddCommand(indexCmd)
}

func addIndexBuild(parentCmd *cobra.Command) {
	opts := &indexBuildOptions{}
	buildCmd := &cobra.Command{
		Short: "build the index of a collection of policies",
		Use:   "build [flags] [directory]",
		Long: `Build the index of a collection of policy materials.

The index catalogs the policies, policy sets and policy groups found under
the directory (the working directory by default) so that applications can
look them up, by the predicate types they evaluate, the framework controls
they check or the words in their names and descriptions, without fetching
and parsing each file.

Every .json and .hjson file is read, except those in directories named
testdata or starting with a dot or an underscore and those matching an
--exclude pattern. When a material exists as both NAME.hjson and NAME.json
only the .json file is indexed.

An --exclude pattern that ends in a slash is of directories: those it
matches are left out with all there is under them. With --only the index is
limited to the directories or files named, and nothing outside of them is
read. It is still an index of the collection: the paths of its entries are
relative to the root, and what they reference outside of it is named. Pushed,
it needs a tag of its own.

A directory that has a file named .noindex is left out with those under
it, whatever the file holds. It is for the materials that are there for
others to reference and not for the users of the collection to find, as
the groups a policy set is assembled from: the set is indexed, and still
references them.

The directory is expected to be the root of a git repository. The index
describes the commit checked out: it is written as an in-toto statement
about it, and the location of each material is pinned to it. Outside of a
repository only the bare index can be written.

With --push the index is stored in an OCI registry as an artifact, tagged
with the commit and, when the commit is the head of the default branch,
with "latest". Pushing is refused while policy files have changes that are
not committed, as the index would not describe the commit it is tagged
with.
`,
		Example: fmt.Sprintf(`  # Write the index of the collection in the working directory
  %[1]s index build -o index.json

  # Sign the index and push it to a registry
  %[1]s index build --sign --push ghcr.io/org/policies/index

  # Two indexes of one collection: all but a directory, and that directory
  %[1]s index build --exclude preview/ --sign --push ghcr.io/org/policies/index
  %[1]s index build --only preview --sign --push ghcr.io/org/policies/index:preview`, appname),
		Args:              cobra.MaximumNArgs(1),
		SilenceErrors:     true,
		PersistentPreRunE: initLogging,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := opts.Validate(); err != nil {
				return err
			}
			cmd.SilenceUsage = true

			dir := "."
			if len(args) > 0 {
				dir = args[0]
			}
			return runIndexBuild(cmd.Context(), opts, dir, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	opts.AddFlags(buildCmd)
	parentCmd.AddCommand(buildCmd)
}

// runIndexBuild builds the index of the collection in dir and writes or
// pushes it as the options say.
func runIndexBuild(ctx context.Context, opts *indexBuildOptions, dir string, stdout, stderr io.Writer) error {
	rev, err := readIndexRevision(opts, dir)
	if err != nil {
		return err
	}

	if opts.push != "" {
		if rev == nil {
			return errors.New("pushing needs the collection to be in a git repository: the index is tagged with its commit")
		}
		if modified := rev.ModifiedMaterials(); len(modified) > 0 {
			return fmt.Errorf(
				"not pushing: the index would not describe commit %s, these policy files have changes not committed:\n  %s",
				rev.Commit, strings.Join(modified, "\n  "),
			)
		}
	}

	if rev != nil && opts.push == "" {
		if modified := rev.ModifiedMaterials(); len(modified) > 0 {
			logrus.Warnf(
				"the index does not describe commit %s: %d policy files have changes not committed", rev.Commit, len(modified),
			)
		}
	}

	builderOpts := []index.OptFn{index.WithOnly(opts.only...), index.WithExclude(opts.exclude...)}
	if rev != nil {
		builderOpts = append(builderOpts, index.WithSource(rev.Source()), index.WithDate(rev.Date))
	}
	idx, err := index.NewBuilder(builderOpts...).Build(dir)
	if err != nil {
		return fmt.Errorf("building the index: %w", err)
	}

	data, err := indexData(opts, idx)
	if err != nil {
		return err
	}

	switch {
	case opts.outputFile != "":
		if err := os.WriteFile(opts.outputFile, append(data, '\n'), 0o600); err != nil {
			return fmt.Errorf("writing the index: %w", err)
		}
	case opts.push == "":
		if _, err := stdout.Write(append(data, '\n')); err != nil {
			return fmt.Errorf("writing the index: %w", err)
		}
	}

	if opts.push == "" {
		return nil
	}
	repository, tag, err := splitPushReference(opts.push)
	if err != nil {
		return err
	}
	tags := index.Tags(rev)
	if tag != "" {
		tags = []string{tag}
	}
	digest, err := index.Push(ctx, repository, tags, data, index.WithAnnotations(index.SourceAnnotations(idx)))
	if err != nil {
		return fmt.Errorf("pushing the index: %w", err)
	}
	fmt.Fprintf( //nolint:errcheck // a status line
		stderr, "✅ index of %d policy materials pushed to %s@%s\n   tags: %s\n",
		len(idx.GetEntries()), repository, digest, strings.Join(tags, ", "),
	)
	return nil
}

// readIndexRevision reads the revision of the repository at dir, with the
// repository URL of the options in place of its origin remote. It returns
// nil when dir is not the root of a git repository and only the bare index
// was asked for.
func readIndexRevision(opts *indexBuildOptions, dir string) (*index.Revision, error) {
	rev, err := index.ReadRevision(dir)
	if err != nil {
		if opts.bare && opts.push == "" {
			logrus.Debugf("building an index without a source: %v", err)
			return nil, nil
		}
		return nil, fmt.Errorf(
			"reading the git revision of the collection (use --bare to index a directory that is not the root of a repository): %w", err,
		)
	}
	if opts.repoURL != "" {
		rev.Locator = opts.repoURL
		if !strings.HasPrefix(rev.Locator, locatorPrefix) {
			rev.Locator = locatorPrefix + rev.Locator
		}
	}
	if rev.Locator == "" && !opts.bare {
		return nil, errors.New("the repository has no origin remote to name the collection with, set --repo-url")
	}
	return rev, nil
}

// indexData returns the index in the form the options ask for: signed,
// stated or bare.
func indexData(opts *indexBuildOptions, idx *api.Index) ([]byte, error) {
	switch {
	case opts.bare:
		return index.MarshalJSON(idx)
	case opts.sign:
		data, err := index.Sign(idx, signer.NewSigner())
		if err != nil {
			return nil, err
		}
		return data, nil
	default:
		statement, err := index.Statement(idx)
		if err != nil {
			return nil, err
		}
		data, err := statement.ToJson()
		if err != nil {
			return nil, fmt.Errorf("marshaling the statement: %w", err)
		}
		return data, nil
	}
}

// splitPushReference splits the value of --push into the repository and
// the tag it names, if any. A colon is a tag separator only after the last
// slash: before it, it is the port of the registry.
func splitPushReference(reference string) (repository, tag string, err error) {
	if strings.Contains(reference, "@") {
		return "", "", fmt.Errorf("invalid push repository %q: it cannot name a digest", reference)
	}
	repository = reference
	if i := strings.LastIndex(reference, ":"); i > strings.LastIndex(reference, "/") {
		repository, tag = reference[:i], reference[i+1:]
		if tag == "" {
			return "", "", fmt.Errorf("invalid push repository %q: empty tag", reference)
		}
	}
	if repository == "" {
		return "", "", fmt.Errorf("invalid push repository %q", reference)
	}
	return repository, tag, nil
}
