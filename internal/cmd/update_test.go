// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carabiner-dev/vcslocator"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/policylabs/policy"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// upstreamRepo is a repository with a set whose policy, which it references
// in the repository itself, changed in the second of its two commits.
func upstreamRepo(t *testing.T) (at func(commit, path string) string, first, last string) {
	t.Helper()
	dir := t.TempDir()
	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	wt, err := repo.Worktree()
	require.NoError(t, err)
	commit := func(files map[string]string) string {
		for name, content := range files {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
			_, err := wt.Add(name)
			require.NoError(t, err)
		}
		hash, err := wt.Commit("change", &git.CommitOptions{
			Author: &object.Signature{Name: "Test", Email: "test@example.com", When: time.Unix(1700000000, 0)},
		})
		require.NoError(t, err)
		return hash.String()
	}
	leaf := `{"id": "leaf", "meta": {"name": "A Leaf"}, "tenets": [{"id": "1", "code": "%s"}]}`
	first = commit(map[string]string{
		"leaf.json": fmt.Sprintf(leaf, "false"),
		"set.json":  `{"id": "community", "policies": [{"source": {"location": {"uri": "$/leaf.json"}}}]}`,
	})
	last = commit(map[string]string{"leaf.json": fmt.Sprintf(leaf, "true")})
	return func(commit, path string) string {
		return "git+" + string(vcslocator.NewFromPath(dir)) + "@" + commit + "#" + path
	}, first, last
}

// groupSource is a policy source with a reference to each location.
func groupSource(locations ...string) string {
	policies := ""
	for i, l := range locations {
		if i > 0 {
			policies += ", "
		}
		policies += fmt.Sprintf(`{"source": {"location": {"uri": %q}}}`, l)
	}
	return `{"id": "mine", "policies": [` + policies + `]}`
}

func runUpdateCommand(t *testing.T, args ...string) (out, errOut string, err error) {
	t.Helper()
	root := &cobra.Command{Use: appname, SilenceUsage: true}
	addCompile(root)
	addCheckUpdate(root)
	addUpdate(root)
	for _, c := range root.Commands() {
		c.PersistentPreRunE = nil // it sets the global logger
	}
	var stdout, stderr bytes.Buffer
	root.SetOut(&stdout)
	root.SetErr(&stderr)
	root.SetArgs(args)
	err = root.Execute()
	return stdout.String(), stderr.String(), err
}

func TestUpdateCommands(t *testing.T) {
	t.Parallel()
	at, first, last := upstreamRepo(t)
	const change = "changed policy leaf (A Leaf): tenets"
	write := func(t *testing.T, content string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "mine.json")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}

	t.Run("check", func(t *testing.T) {
		t.Parallel()
		out, _, err := runUpdateCommand(t, "check-update", write(t, groupSource(at(first, "leaf.json"))))
		require.NoError(t, err)
		require.Contains(t, out, change)
		require.Contains(t, out, first[:shortCommitLen]+" | "+last[:shortCommitLen])
	})

	t.Run("what cannot be checked is reported", func(t *testing.T) {
		t.Parallel()
		path := write(t, groupSource(at(first, "gone.json"), at(first, "leaf.json")))
		out, errOut, err := runUpdateCommand(t, "check-update", path)
		require.ErrorContains(t, err, "1 reference could not be checked")
		require.Contains(t, out, change)
		require.Contains(t, errOut, "gone.json")

		_, errOut, err = runUpdateCommand(t, "update", "--force", path)
		require.ErrorContains(t, err, "1 reference could not be checked")
		require.Contains(t, errOut, "gone.json")
		got, rerr := os.ReadFile(path)
		require.NoError(t, rerr)
		require.Equal(t, groupSource(at(first, "gone.json"), at(last, "leaf.json")), string(got))
	})

	t.Run("a plan keeps the changes and is applied", func(t *testing.T) {
		t.Parallel()
		path := write(t, groupSource(at(first, "set.json"), at(first, "gone.json")))
		out, _, err := runUpdateCommand(t, "check-update", "--format", "json", path)
		require.Error(t, err)
		var plan updatePlan
		require.NoError(t, json.Unmarshal([]byte(out), &plan))
		require.Len(t, plan.Unchecked, 1)
		require.Equal(t, at(first, "gone.json"), plan.Unchecked[0].Reference)

		planFile := filepath.Join(t.TempDir(), "plan.json")
		require.NoError(t, os.WriteFile(planFile, []byte(out), 0o600))
		out, _, err = runUpdateCommand(t, "update", "--force", "--from-json", planFile)
		require.NoError(t, err)
		require.Contains(t, out, change)
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, groupSource(at(last, "set.json"), at(first, "gone.json")), string(got))
	})

	t.Run("a compiled policy", func(t *testing.T) {
		t.Parallel()
		compile := func(commit string) string {
			out, _, err := runUpdateCommand(t, "compile", at(commit, "set.json"))
			require.NoError(t, err)
			return out
		}
		path := write(t, compile(first))
		plan, _, err := runUpdateCommand(t, "check-update", "--format", "json", path)
		require.NoError(t, err)

		out, _, err := runUpdateCommand(t, "update", "--force", path)
		require.NoError(t, err)
		require.Contains(t, out, change)
		require.Contains(t, out, "compiled again from its source")
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, compile(last), string(got))

		// The same through a plan.
		require.NoError(t, os.WriteFile(path, []byte(compile(first)), 0o600))
		planFile := filepath.Join(t.TempDir(), "plan.json")
		require.NoError(t, os.WriteFile(planFile, []byte(plan), 0o600))
		_, _, err = runUpdateCommand(t, "update", "--force", "--from-json", planFile)
		require.NoError(t, err)
		got, err = os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, compile(last), string(got))
	})

	t.Run("an edited compiled policy", func(t *testing.T) {
		t.Parallel()
		out, _, err := runUpdateCommand(t, "compile", at(first, "leaf.json"))
		require.NoError(t, err)
		edited := strings.Replace(out, "A Leaf", "My Leaf", 1)
		path := write(t, edited)
		_, errOut, err := runUpdateCommand(t, "update", "--force", path)
		require.Error(t, err)
		require.Contains(t, errOut, "it was edited")
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, edited, string(got))
	})

	t.Run("nothing to update", func(t *testing.T) {
		t.Parallel()
		out, errOut, err := runUpdateCommand(t, "update", write(t, groupSource(at(last, "set.json"))))
		require.NoError(t, err)
		require.Empty(t, out)
		require.Contains(t, errOut, "no policy references have updates")
	})

	t.Run("remote locations are skipped", func(t *testing.T) {
		t.Parallel()
		_, errOut, err := runUpdateCommand(t, "update", at(first, "set.json"))
		require.ErrorContains(t, err, "no files or directories")
		require.Contains(t, errOut, "skipping")
	})
}

func TestWrapWords(t *testing.T) {
	t.Parallel()
	require.Equal(t, []string{"one two", "three", "seventeen", "x"}, wrapWords("one two three seventeen x", 7))
	require.Empty(t, wrapWords("", 7))
}

func TestDescribeUpdate(t *testing.T) {
	t.Parallel()
	require.Equal(t, []string{
		"changed policy set s (A Set): description, common",
		"added policy p in g/b",
	}, describeUpdate(&policy.RefUpdate{Changes: []*policy.Change{
		{Action: policy.ChangeChanged, Type: policy.ElementPolicySet, ID: "s", Name: "A Set", Fields: []string{"meta.description", "common"}},
		{Action: policy.ChangeAdded, Type: policy.ElementPolicy, ID: "p", In: []string{"g", "b"}},
	}}))
	require.Equal(t, []string{"pins the reference, which names no commit"}, describeUpdate(&policy.RefUpdate{}))
}
