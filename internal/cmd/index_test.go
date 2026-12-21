// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/policylabs/policy/index"
	"github.com/policylabs/policy/predicate"
	"github.com/stretchr/testify/require"
)

const (
	testPushRepo     = "ghcr.io/org/policies/index"
	testPushRepoPort = "localhost:5000/policies/index"
)

const indexTestPolicy = `{
    "id": "vex-present",
    "meta": { "name": "Has VEX" },
    "tenets": [
        { "code": "true", "predicates": { "types": [ "https://openvex.dev/ns/v0.2.0" ] } }
    ]
}`

// indexTestPart is the directory the tests index a collection without, or
// alone.
const indexTestPart = "preview"

// indexTestCollection writes a collection with one policy in a new
// directory and, when asked to, commits it to a git repository there with
// an origin remote. It returns the directory and the commit.
func indexTestCollection(t *testing.T, repository bool) (dir, commit string) {
	t.Helper()
	dir = t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "vex"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vex", "present.json"), []byte(indexTestPolicy), 0o600))
	if !repository {
		return dir, ""
	}

	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	wt, err := repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, wt.AddGlob("."))
	sig := &object.Signature{Name: "Test", Email: "test@example.com", When: time.Date(2026, 12, 10, 8, 30, 0, 0, time.UTC)}
	hash, err := wt.Commit("policies", &git.CommitOptions{Author: sig, Committer: sig})
	require.NoError(t, err)
	_, err = repo.CreateRemote(&config.RemoteConfig{Name: "origin", URLs: []string{"git@github.com:example/policies.git"}})
	require.NoError(t, err)
	return dir, hash.String()
}

func TestIndexBuild(t *testing.T) {
	t.Parallel()

	t.Run("statement", func(t *testing.T) {
		t.Parallel()
		dir, commit := indexTestCollection(t, true)
		var stdout, stderr bytes.Buffer
		require.NoError(t, runIndexBuild(t.Context(), &indexBuildOptions{}, dir, &stdout, &stderr))

		idx, verification, err := index.Parse(stdout.Bytes())
		require.NoError(t, err)
		require.Nil(t, verification)
		require.Contains(t, stdout.String(), string(predicate.IndexPredicateType))
		require.Equal(t, "git+https://github.com/example/policies", idx.GetSource().GetUri())
		require.Equal(t, commit, idx.GetSource().GetDigest()["gitCommit"])
		require.Len(t, idx.GetEntries(), 1)
		require.Equal(t,
			"git+https://github.com/example/policies@"+commit+"#vex/present.json",
			idx.GetEntries()[0].GetLocation().GetUri(),
		)
	})

	t.Run("repo-url", func(t *testing.T) {
		t.Parallel()
		dir, _ := indexTestCollection(t, true)
		for _, repoURL := range []string{"https://github.com/upstream/policies", "git+https://github.com/upstream/policies"} {
			var stdout, stderr bytes.Buffer
			require.NoError(t, runIndexBuild(t.Context(), &indexBuildOptions{repoURL: repoURL}, dir, &stdout, &stderr))
			idx, _, err := index.Parse(stdout.Bytes())
			require.NoError(t, err)
			require.Equal(t, "git+https://github.com/upstream/policies", idx.GetSource().GetUri())
		}
	})

	t.Run("output-file", func(t *testing.T) {
		t.Parallel()
		dir, _ := indexTestCollection(t, true)
		out := filepath.Join(t.TempDir(), "index.json")
		var stdout, stderr bytes.Buffer
		require.NoError(t, runIndexBuild(t.Context(), &indexBuildOptions{outputFile: out}, dir, &stdout, &stderr))
		require.Empty(t, stdout.String())

		data, err := os.ReadFile(out)
		require.NoError(t, err)
		idx, _, err := index.Parse(data)
		require.NoError(t, err)
		require.Len(t, idx.GetEntries(), 1)
	})

	t.Run("bare", func(t *testing.T) {
		t.Parallel()
		dir, commit := indexTestCollection(t, true)
		var stdout, stderr bytes.Buffer
		require.NoError(t, runIndexBuild(t.Context(), &indexBuildOptions{bare: true}, dir, &stdout, &stderr))
		require.NotContains(t, stdout.String(), `"_type"`)
		idx, _, err := index.Parse(stdout.Bytes())
		require.NoError(t, err)
		require.Equal(t, commit, idx.GetSource().GetDigest()["gitCommit"])
	})

	t.Run("exclude", func(t *testing.T) {
		t.Parallel()
		dir, _ := indexTestCollection(t, true)
		var stdout, stderr bytes.Buffer
		require.NoError(t, runIndexBuild(t.Context(), &indexBuildOptions{exclude: []string{"vex/*"}}, dir, &stdout, &stderr))
		idx, _, err := index.Parse(stdout.Bytes())
		require.NoError(t, err)
		require.Empty(t, idx.GetEntries())
	})

	t.Run("noindex", func(t *testing.T) {
		t.Parallel()
		dir, _ := indexTestCollection(t, false)
		var stdout, stderr bytes.Buffer
		require.NoError(t, runIndexBuild(t.Context(), &indexBuildOptions{bare: true}, dir, &stdout, &stderr))
		idx, _, err := index.Parse(stdout.Bytes())
		require.NoError(t, err)
		require.Len(t, idx.GetEntries(), 1)

		// The directory is left out once it has the file
		require.NoError(t, os.WriteFile(filepath.Join(dir, "vex", index.NoIndexFile), nil, 0o600))
		stdout.Reset()
		require.NoError(t, runIndexBuild(t.Context(), &indexBuildOptions{bare: true}, dir, &stdout, &stderr))
		idx, _, err = index.Parse(stdout.Bytes())
		require.NoError(t, err)
		require.Empty(t, idx.GetEntries())
	})

	t.Run("only-and-excluded-directories", func(t *testing.T) {
		t.Parallel()
		dir, _ := indexTestCollection(t, false)
		require.NoError(t, os.MkdirAll(filepath.Join(dir, indexTestPart, "vex"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, indexTestPart, "vex", "present.json"), []byte(indexTestPolicy), 0o600))

		paths := func(opts *indexBuildOptions) []string {
			var stdout, stderr bytes.Buffer
			opts.bare = true
			require.NoError(t, runIndexBuild(t.Context(), opts, dir, &stdout, &stderr))
			idx, _, err := index.Parse(stdout.Bytes())
			require.NoError(t, err)
			found := make([]string, 0, len(idx.GetEntries()))
			for _, e := range idx.GetEntries() {
				found = append(found, e.GetPath())
			}
			return found
		}
		require.Equal(t, []string{"preview/vex/present.json", "vex/present.json"}, paths(&indexBuildOptions{}))
		require.Equal(t, []string{"vex/present.json"}, paths(&indexBuildOptions{exclude: []string{indexTestPart + "/"}}))
		require.Equal(t, []string{"preview/vex/present.json"}, paths(&indexBuildOptions{only: []string{indexTestPart}}))

		var stdout, stderr bytes.Buffer
		err := runIndexBuild(t.Context(), &indexBuildOptions{bare: true, only: []string{"nowhere"}}, dir, &stdout, &stderr)
		require.ErrorContains(t, err, "nowhere")
	})

	t.Run("not-a-repository", func(t *testing.T) {
		t.Parallel()
		dir, _ := indexTestCollection(t, false)
		var stdout, stderr bytes.Buffer

		// A statement needs the commit to be about
		require.Error(t, runIndexBuild(t.Context(), &indexBuildOptions{}, dir, &stdout, &stderr))

		// The bare index does not
		require.NoError(t, runIndexBuild(t.Context(), &indexBuildOptions{bare: true}, dir, &stdout, &stderr))
		idx, _, err := index.Parse(stdout.Bytes())
		require.NoError(t, err)
		require.Nil(t, idx.GetSource())
		require.Len(t, idx.GetEntries(), 1)

		// And nothing is pushed without a commit to tag it with
		err = runIndexBuild(t.Context(), &indexBuildOptions{bare: true, push: "registry.invalid/policies/index"}, dir, &stdout, &stderr)
		require.Error(t, err)
	})

	t.Run("push-refused-when-modified", func(t *testing.T) {
		t.Parallel()
		dir, commit := indexTestCollection(t, true)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "vex", "new.json"), []byte(indexTestPolicy), 0o600))
		var stdout, stderr bytes.Buffer
		err := runIndexBuild(t.Context(), &indexBuildOptions{push: "registry.invalid/policies/index"}, dir, &stdout, &stderr)
		require.ErrorContains(t, err, "vex/new.json")
		require.ErrorContains(t, err, commit)
		require.Empty(t, stdout.String())
	})
}

func TestIndexBuildOptionsValidate(t *testing.T) {
	t.Parallel()
	require.NoError(t, (&indexBuildOptions{}).Validate())
	require.NoError(t, (&indexBuildOptions{sign: true, push: testPushRepo}).Validate())
	require.Error(t, (&indexBuildOptions{sign: true, bare: true}).Validate())
	require.Error(t, (&indexBuildOptions{push: testPushRepo + "@sha256:abc"}).Validate())

	// The index of a part is pushed under a tag of its own, never under
	// those of the index of the whole collection
	require.NoError(t, (&indexBuildOptions{only: []string{indexTestPart}}).Validate())
	require.NoError(t, (&indexBuildOptions{only: []string{indexTestPart}, push: testPushRepo + ":" + indexTestPart}).Validate())
	require.ErrorContains(t, (&indexBuildOptions{only: []string{indexTestPart}, push: testPushRepo}).Validate(), "tag")
}

func TestSplitPushReference(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		reference  string
		repository string
		tag        string
		mustErr    bool
	}{
		{"no-tag", testPushRepo, testPushRepo, "", false},
		{"tag", testPushRepo + ":test", testPushRepo, "test", false},
		{"port", testPushRepoPort, testPushRepoPort, "", false},
		{"port-and-tag", testPushRepoPort + ":test", testPushRepoPort, "test", false},
		{"digest", testPushRepo + "@sha256:abc", "", "", true},
		{"empty-tag", testPushRepo + ":", "", "", true},
		{"only-tag", ":test", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repository, tag, err := splitPushReference(tc.reference)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.repository, repository)
			require.Equal(t, tc.tag, tag)
		})
	}
}
