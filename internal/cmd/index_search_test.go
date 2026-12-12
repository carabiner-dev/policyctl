// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	intoto "github.com/in-toto/attestation/go/v1"
	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/index"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	searchTypeOSV  = "https://ossf.github.io/osv-schema/results"
	searchTypeSLSA = "https://slsa.dev/provenance/v1"
	searchRepo     = "git+https://github.com/example/policies"
	searchCommit   = "0123456789abcdef0123456789abcdef01234567"
	searchPathOSV  = "osv/no-vulns.json"
	searchPathCopy = "copy/no-vulns.json"
	searchPathSLSA = "slsa/builder-id.json"
	searchPathVM   = "groups/osps/vm-05.json"
	searchIDOSV    = "no-vulns"
	searchIDSLSA   = "slsa-builder-id"
	searchIDVM     = "OSPS-VM-05"
	searchFwOSPS   = "OSPS"
	searchFwSLSA   = "SLSA"
)

func searchLocation(path string) *intoto.ResourceDescriptor {
	return &intoto.ResourceDescriptor{
		Uri:    searchRepo + "@" + searchCommit + "#" + path,
		Digest: map[string]string{"sha256": strings.Repeat("ab", 32)},
	}
}

// searchTestIndex writes an index to a file and returns its path.
func searchTestIndex(t *testing.T) string {
	t.Helper()
	required := true
	idx := &api.Index{
		Source: index.Source(searchRepo, searchCommit),
		Entries: []*api.IndexEntry{
			{
				Path:           searchPathCopy,
				Kind:           api.MaterialKind_MATERIAL_KIND_POLICY,
				Id:             searchIDOSV,
				Name:           "A copy",
				Location:       searchLocation(searchPathCopy),
				PredicateTypes: []string{"https://example.com/other/v1"},
			},
			{
				Path:           searchPathVM,
				Kind:           api.MaterialKind_MATERIAL_KIND_POLICY_GROUP,
				Id:             searchIDVM,
				Name:           "No Exploitable Vulnerabilities",
				Location:       searchLocation(searchPathVM),
				PredicateTypes: []string{searchTypeOSV + "@v1"},
				Controls:       []*api.Control{{Framework: searchFwOSPS, Class: "VM", Id: "05", Title: "Address vulnerabilities"}},
				Frameworks:     []*api.FrameworkRef{{Id: searchFwOSPS}},
				Uses:           []*api.IndexReference{{Id: searchIDOSV, Uri: "$/" + searchPathOSV, Path: searchPathOSV}},
			},
			{
				Path:           searchPathOSV,
				Kind:           api.MaterialKind_MATERIAL_KIND_POLICY,
				Id:             searchIDOSV,
				Name:           "No vulnerabilities",
				Description:    "Fails when the OSV scan reports findings.",
				Location:       searchLocation(searchPathOSV),
				PredicateTypes: []string{searchTypeOSV + "@v1"},
				Transformers:   []string{"internal:vex"},
				UsedBy:         []string{searchPathVM},
			},
			{
				Path:           searchPathSLSA,
				Kind:           api.MaterialKind_MATERIAL_KIND_POLICY,
				Id:             searchIDSLSA,
				Name:           "Expected Builder",
				Location:       searchLocation(searchPathSLSA),
				PredicateTypes: []string{searchTypeSLSA},
				Controls:       []*api.Control{{Framework: searchFwSLSA, Class: "BUILD", Id: "LEVEL_1"}},
				Frameworks:     []*api.FrameworkRef{{Id: searchFwSLSA}},
				Context: map[string]*api.ContextVal{
					"builderId": {Type: "string", Required: &required},
					"strict":    {Type: "bool", Default: structpb.NewBoolValue(true)},
				},
			},
		},
	}
	data, err := index.MarshalJSON(idx)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "index.json")
	require.NoError(t, os.WriteFile(file, data, 0o600))
	return file
}

// searchPaths runs a search and returns the paths found, read from the
// JSON output.
func searchPaths(t *testing.T, opts *indexSearchOptions, words ...string) []string {
	t.Helper()
	opts.format = formatJSON
	require.NoError(t, opts.Validate())
	var stdout, stderr bytes.Buffer
	require.NoError(t, runIndexSearch(t.Context(), opts, words, &stdout, &stderr))

	var entries []struct {
		Path string `json:"path"`
	}
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &entries))
	paths := make([]string, 0, len(entries))
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	return paths
}

func TestIndexSearch(t *testing.T) {
	t.Parallel()
	file := searchTestIndex(t)
	source := indexSourceOptions{index: file}

	// An attestation to take the predicate type from
	attestationFile := filepath.Join(t.TempDir(), "scan.intoto.json")
	require.NoError(t, os.WriteFile(attestationFile, []byte(`{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": [{"name": "artifact", "digest": {"sha256": "`+strings.Repeat("cd", 32)+`"}}],
		"predicateType": "`+searchTypeOSV+`@v1.6.7",
		"predicate": {"results": []}
	}`), 0o600))

	for _, tc := range []struct {
		name   string
		opts   indexSearchOptions
		words  []string
		expect []string
	}{
		{"everything", indexSearchOptions{}, nil, []string{searchPathCopy, searchPathVM, searchPathOSV, searchPathSLSA}},
		{"words", indexSearchOptions{}, []string{"osv", "findings"}, []string{searchPathOSV}},
		{"kind", indexSearchOptions{kinds: []string{kindGroup}}, nil, []string{searchPathVM}},
		{"type-versioned", indexSearchOptions{types: []string{searchTypeOSV + "@v1.6.7"}}, nil, []string{searchPathVM, searchPathOSV}},
		{"type-exact", indexSearchOptions{types: []string{searchTypeOSV + "@v1.6.7"}, exactTypes: true}, nil, []string{}},
		{"attestation", indexSearchOptions{attestations: []string{attestationFile}}, nil, []string{searchPathVM, searchPathOSV}},
		{"framework", indexSearchOptions{frameworks: []string{"slsa"}}, nil, []string{searchPathSLSA}},
		{"control", indexSearchOptions{controls: []string{searchIDVM}}, nil, []string{searchPathVM}},
		{"control-case", indexSearchOptions{controls: []string{"osps-vm-05"}}, nil, []string{searchPathVM}},
		{"control-class", indexSearchOptions{controls: []string{"OSPS-VM"}}, nil, []string{searchPathVM}},
		{"control-framework", indexSearchOptions{controls: []string{searchFwSLSA}}, nil, []string{searchPathSLSA}},
		{"control-any-of", indexSearchOptions{controls: []string{"OSPS-VM", "SLSA-BUILD-LEVEL_1"}}, nil, []string{searchPathVM, searchPathSLSA}},
		// A label only matches up to a separator
		{"control-partial-component", indexSearchOptions{controls: []string{"OSPS-V"}}, nil, []string{}},
		{"control-other", indexSearchOptions{controls: []string{"OSPS-VM-06"}}, nil, []string{}},
		{"signed", indexSearchOptions{signed: true}, nil, []string{}},
		{"combined", indexSearchOptions{kinds: []string{kindPolicy}, types: []string{searchTypeOSV + "@v1"}}, []string{"vulnerabilities"}, []string{searchPathOSV}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := tc.opts
			opts.indexSourceOptions = source
			require.Equal(t, tc.expect, searchPaths(t, &opts, tc.words...))
		})
	}
}

func TestIndexSearchFormats(t *testing.T) {
	t.Parallel()
	file := searchTestIndex(t)
	run := func(t *testing.T, opts *indexSearchOptions, words ...string) (stdout, stderr string) {
		t.Helper()
		opts.index = file
		require.NoError(t, opts.Validate())
		var out, errOut bytes.Buffer
		require.NoError(t, runIndexSearch(t.Context(), opts, words, &out, &errOut))
		return out.String(), errOut.String()
	}

	t.Run("table", func(t *testing.T) {
		t.Parallel()
		stdout, stderr := run(t, &indexSearchOptions{format: formatTable, kinds: []string{kindGroup}})
		lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
		require.Len(t, lines, 3)
		require.Equal(t, []string{"KIND", "ID", "NAME", "PATH"}, strings.Fields(lines[0]))
		require.Empty(t, strings.Trim(lines[1], " ─"), "a rule under the header")
		require.Equal(t,
			[]string{"group", searchIDVM, "No", "Exploitable", "Vulnerabilities", searchPathVM},
			strings.Fields(lines[2]),
		)

		// What the index describes goes to stderr, apart from the results
		require.Contains(t, stderr, "index of 4 policy materials from https://github.com/example/policies at 0123456789ab")
		require.Contains(t, stderr, "not signed")
	})

	t.Run("table-nothing-found", func(t *testing.T) {
		t.Parallel()
		stdout, _ := run(t, &indexSearchOptions{format: formatTable}, "nothing-has-this")
		require.Equal(t, "No policy materials found.\n", stdout)
	})

	t.Run("uri", func(t *testing.T) {
		t.Parallel()
		stdout, _ := run(t, &indexSearchOptions{format: formatURI, frameworks: []string{searchFwOSPS, searchFwSLSA}})
		require.Equal(t,
			searchRepo+"@"+searchCommit+"#"+searchPathVM+"\n"+searchRepo+"@"+searchCommit+"#"+searchPathSLSA+"\n",
			stdout,
		)
	})

	t.Run("json-nothing-found", func(t *testing.T) {
		t.Parallel()
		stdout, _ := run(t, &indexSearchOptions{format: formatJSON}, "nothing-has-this")
		require.JSONEq(t, "[]", stdout)
	})
}

// The table fits the width it is given: the names and the paths are
// shortened, the kinds and the IDs never are.
func TestEntriesTableFitsWidth(t *testing.T) {
	t.Parallel()
	entries := []*api.IndexEntry{
		{
			Kind: api.MaterialKind_MATERIAL_KIND_POLICY_GROUP,
			Id:   "OSPS-VM-01",
			Name: "Coordinated Vulnerability Disclosure Policy",
			Path: "groups/osps-baseline/osps-vm-01.json",
		},
		{
			Kind: api.MaterialKind_MATERIAL_KIND_POLICY,
			Id:   "openvex-no-exploitable-vulns",
			Name: "No Exploitable Vulnerabilities",
			Path: "openvex/no-exploitable-vulns-osv.json",
		},
	}

	render := func(t *testing.T, width int) []string {
		t.Helper()
		var out bytes.Buffer
		require.NoError(t, writeEntriesTable(&out, entries, width))
		return strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	}

	// With room for it, everything is whole
	wide := strings.Join(render(t, 200), "\n")
	for _, e := range entries {
		require.Contains(t, wide, e.GetName())
		require.Contains(t, wide, e.GetPath())
	}
	require.NotContains(t, wide, "…")

	for _, width := range []int{100, 80, 64} {
		lines := render(t, width)
		require.Len(t, lines, 4)
		for _, line := range lines {
			require.LessOrEqual(t, utf8.RuneCountInString(line), width, "width %d: %q", width, line)
		}
		table := strings.Join(lines, "\n")
		require.Contains(t, table, "…", "width %d", width)
		for _, e := range entries {
			require.Contains(t, table, e.GetId(), "width %d", width)
		}
		require.Contains(t, table, " group ")
		require.Contains(t, table, " policy ")
		// A shortened path keeps its end
		require.Contains(t, table, "json", "width %d", width)
	}
}

func TestIndexSearchOptionsValidate(t *testing.T) {
	t.Parallel()
	require.NoError(t, (&indexSearchOptions{format: formatTable, kinds: []string{kindPolicy, kindSet, kindGroup}}).Validate())
	require.Error(t, (&indexSearchOptions{format: formatTable, kinds: []string{"policies"}}).Validate())
	require.Error(t, (&indexSearchOptions{format: "yaml"}).Validate())
}

func TestIndexSearchAttestationErrors(t *testing.T) {
	t.Parallel()
	opts := &indexSearchOptions{
		indexSourceOptions: indexSourceOptions{index: searchTestIndex(t)},
		format:             formatTable,
		attestations:       []string{filepath.Join(t.TempDir(), "missing.json")},
	}
	var stdout, stderr bytes.Buffer
	require.Error(t, runIndexSearch(t.Context(), opts, nil, &stdout, &stderr))
}

func TestIndexShow(t *testing.T) {
	t.Parallel()
	file := searchTestIndex(t)
	show := func(t *testing.T, format, name string) (string, error) {
		t.Helper()
		opts := &indexShowOptions{indexSourceOptions: indexSourceOptions{index: file}, format: format}
		require.NoError(t, opts.Validate())
		var stdout, stderr bytes.Buffer
		err := runIndexShow(t.Context(), opts, name, &stdout, &stderr)
		return stdout.String(), err
	}

	t.Run("by-id", func(t *testing.T) {
		t.Parallel()
		out, err := show(t, formatText, searchIDSLSA)
		require.NoError(t, err)
		require.Contains(t, out, "ID:            "+searchIDSLSA)
		require.Contains(t, out, "Kind:          policy")
		require.Contains(t, out, "Locator:       "+searchRepo+"@"+searchCommit+"#"+searchPathSLSA)
		require.Contains(t, out, "Predicate types:\n  "+searchTypeSLSA)
		require.Contains(t, out, "Controls:\n  SLSA-BUILD-LEVEL_1")
		require.Contains(t, out, "Context values:\n  builderId (string), required\n  strict (bool), default true")
	})

	t.Run("by-path", func(t *testing.T) {
		t.Parallel()
		out, err := show(t, formatText, searchPathVM)
		require.NoError(t, err)
		require.Contains(t, out, "ID:            "+searchIDVM)
		require.Contains(t, out, "Controls:\n  "+searchIDVM+"  Address vulnerabilities")
		require.Contains(t, out, "Uses:\n  "+searchIDOSV+"  "+searchPathOSV)
	})

	t.Run("used-by", func(t *testing.T) {
		t.Parallel()
		out, err := show(t, formatText, searchPathOSV)
		require.NoError(t, err)
		require.Contains(t, out, "Fails when the OSV scan reports findings.")
		require.Contains(t, out, "Transformers:\n  internal:vex")
		require.Contains(t, out, "Used by:\n  "+searchPathVM)
	})

	t.Run("json", func(t *testing.T) {
		t.Parallel()
		out, err := show(t, formatJSON, searchIDSLSA)
		require.NoError(t, err)
		var entry struct {
			Path string `json:"path"`
		}
		require.NoError(t, json.Unmarshal([]byte(out), &entry))
		require.Equal(t, searchPathSLSA, entry.Path)
	})

	t.Run("ambiguous-id", func(t *testing.T) {
		t.Parallel()
		_, err := show(t, formatText, searchIDOSV)
		require.ErrorContains(t, err, searchPathCopy)
		require.ErrorContains(t, err, searchPathOSV)
	})

	t.Run("unknown", func(t *testing.T) {
		t.Parallel()
		_, err := show(t, formatText, "missing")
		require.Error(t, err)
	})

	t.Run("bad-format", func(t *testing.T) {
		t.Parallel()
		require.Error(t, (&indexShowOptions{format: formatTable}).Validate())
	})
}

func TestIndexAllowedSigners(t *testing.T) {
	t.Parallel()
	other := "sigstore::https://issuer.example::releaser@example.com"
	for _, tc := range []struct {
		name   string
		opts   indexSourceOptions
		expect []string
	}{
		// The index of the community policies is pinned to its publisher
		{"community-default", indexSourceOptions{index: communityIndex}, []string{communityIndexSigner}},
		{"community-commit", indexSourceOptions{index: communityIndexRepository + ":" + searchCommit}, []string{communityIndexSigner}},
		{"community-digest", indexSourceOptions{index: communityIndexRepository + "@sha256:abc"}, []string{communityIndexSigner}},
		{"community-no-tag", indexSourceOptions{index: communityIndexRepository}, []string{communityIndexSigner}},
		{"community-explicit", indexSourceOptions{index: communityIndex, signers: []string{other}}, []string{other}},
		{"other-index", indexSourceOptions{index: "ghcr.io/example/policies/index:latest"}, nil},
		{"other-index-signer", indexSourceOptions{index: "ghcr.io/example/policies/index:latest", signers: []string{other}}, []string{other}},
		// Not the community repository, though it starts like it
		{"lookalike", indexSourceOptions{index: communityIndexRepository + "-mirror:latest"}, nil},
		{"file", indexSourceOptions{index: "index.json"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.expect, tc.opts.allowedSigners())
		})
	}
}

func TestIndexOpenRequiresSigner(t *testing.T) {
	t.Parallel()
	// A file that is not signed is refused when a signer is required
	opts := &indexSourceOptions{
		index:   searchTestIndex(t),
		signers: []string{"sigstore::https://issuer.example::releaser@example.com"},
	}
	var stderr bytes.Buffer
	_, err := opts.open(t.Context(), &stderr)
	require.ErrorIs(t, err, index.ErrNotSigned)
}
