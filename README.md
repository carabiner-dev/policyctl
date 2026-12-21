# policyctl

`policyctl` is the command line tool to author, inspect, sign, test and
document [AMPEL](https://github.com/policylabs/ampel) policy materials:
policies, policy sets and policy groups.

## Installing

```console
go install github.com/carabiner-dev/policyctl@latest
```

## Commands

| Command | Purpose |
|---------|---------|
| `create` | Create skeleton policies and policy sets |
| `parse` | Parse a policy file and report problems |
| `compile` | Compile a policy or policy set, from a file or a repository, into a standalone file with everything it references |
| `check-update` / `update` | Check policy references and compiled policies for newer versions, and update them |
| `sign` / `verify` | Sign a policy or policy set, and verify a signed one |
| `keys` | Tools to work with signing keys |
| `test` | Run policy tests from a `.ptests.yaml` file |
| `doc` | Generate documentation for a policy, set or group |
| `doc index` | Generate an index of policy materials |
| `index build` | Build the searchable index of a policy collection and push it to an OCI registry |
| `index search` / `index show` | Search the index of a policy collection, and show what it says about one material |

Run `policyctl <command> --help` for the flags of each command.

## Generating documentation

`policyctl doc` reads a policy, policy set or policy group (JSON or HJSON),
compiles it, and writes a document describing it: an overview table, the
context values and identities it declares, its tenets with their evaluation
code and messages, and a diagram of its structure.

```console
policyctl doc slsa/slsa-build-point.hjson             # rendered in the terminal
policyctl doc -o slsa/slsa-build-point.md slsa/slsa-build-point.hjson
policyctl doc -f html -o build-point.html slsa/slsa-build-point.hjson
```

The format is `terminal` by default and is inferred from the output file
extension (`.html` or `.htm` for HTML, markdown otherwise); `--format` sets it
explicitly. A policy that declares a `name` in its metadata is titled by
that name, with its ID shown in the overview table.

### Diagrams

Every document embeds a [mermaid](https://mermaid.js.org/) diagram under its
*Structure* section, rendered inline by viewers that support mermaid and by
the HTML output.

- A **policy** diagram shows its inputs, the attestation (predicate) types
  it consumes, the context values it takes with their type, required flag
  and default, and any evidence chain links, followed by its tenets. When a
  policy has several tenets, a decision node states how they combine: *ALL
  tenets must pass* under `AND` (the default) or *ANY tenet passing
  suffices* under `OR`.
- A **policy group** diagram shows its blocks and the policies each block
  offers as alternatives, with the assert mode combining the blocks and, for
  blocks with several policies, the mode combining those.
- A **policy set** diagram shows its policies with their tenets, and its
  groups with their blocks.

Two flags control the diagrams:

| Flag | Default | Effect |
|------|---------|--------|
| `--diagram` | `true` | Embed diagrams. `--diagram=false` omits every diagram. |
| `--policy-details` | `false` | Also add each embedded policy's own diagram to set and group documents. |

Diagrams are rendered through the `Diagrammer` interface of the
`pkg/doc` package, so other diagram languages can be added without touching
the document generator.

### Indexes

`policyctl doc index` writes an index of the policy materials given on the
command line, meant to sit as the `README.md` of a directory of policies:

```console
policyctl doc index -o slsa/README.md slsa/*.hjson
policyctl doc index -f html -o index.html slsa/*.hjson groups/*/*.hjson
```

The index has a section per kind of material, each a table:

| Section | Columns |
|---------|---------|
| Policies | ID, name, predicate types the policy consumes (one per line) |
| Policy sets | ID, number of policies, number of groups, predicate types consumed by everything in the set |
| Policy groups | ID, number of blocks, number of policies across the blocks, predicate types consumed by the policies in the group |

Sections without entries are omitted. Each ID links to the material's own
document, expected next to its source file with the `.md` extension, which is
what `policyctl doc -o` produces when given the same base name. Links are
relative to the index location.

Each table sits between marker comments:

```markdown
<!-- policyctl:index:policies:begin -->
| ID | Name | Predicate types |
...
<!-- policyctl:index:policies:end -->
```

When the markdown output file already exists, only the text between the
markers is replaced and everything else is kept. This lets a directory
README carry its own title, an introduction and text within each section
that survive regeneration. A section that gains entries but has no markers
yet is appended at the end. `--title` names a newly created index (default
*Policy index*). HTML output is always rendered from scratch.

## Indexing a policy collection

`policyctl index build` catalogs the policies, policy sets and policy groups
of a collection, usually a git repository, into an index applications can
search without fetching and parsing each file: by the predicate types a
material evaluates, the framework controls it checks or the words in its
name and description.

```console
policyctl index build -o index.json                 # the collection in the working directory
policyctl index build --exclude 'wip/*' ../policies # another directory, leaving files out
policyctl index build --sign --push ghcr.io/org/policies/index
```

Every `.json` and `.hjson` file under the directory is read, except those in
directories named `testdata` or starting with a dot or an underscore and
those matching an `--exclude` pattern. A material that exists as both
`NAME.hjson` and `NAME.json` is indexed once, as the `.json` file. Sets and
groups are indexed compiled, so their entries cover the policies they pull
in.

An `--exclude` pattern that ends in a slash is of directories: those it
matches are left out with all there is under them. `--only` limits the index
to the directories or files it names, and nothing outside of them is read.
Together they give two indexes of one collection, as that of what is to come
next to that of what is there:

```console
policyctl index build --exclude preview/ --sign --push ghcr.io/org/policies/index
policyctl index build --only preview --sign --push ghcr.io/org/policies/index:preview
```

An index of a part is still one of the collection: the paths of its entries
are relative to the root, and what they reference outside of the part is
named. Pushed, it needs a tag of its own, so that it does not take the place
of the index of the whole collection under `latest`.

A directory that has a file named `.noindex` is left out, with those under
it. It is for the materials that are there for others to reference and not
for the users of the collection to find, as the groups a policy set is
assembled from. The set is indexed and still references them:

```console
touch groups/osps-baseline/.noindex
```

The directory is expected to be the root of a git repository. The index
describes the commit checked out: it is written as an in-toto statement
about that commit (`https://policylabs.dev/ampel/policyindex/v0`) and the
location of every material is pinned to it. `--repo-url` names the
repository when it should not be read from the `origin` remote, `--sign`
signs the statement with sigstore and `--bare` writes the index alone.

`--push` stores the index in an OCI registry as an artifact, not an image,
tagged with the commit and, when the commit is the head of the default
branch, with `latest`. Naming a tag (`--push ghcr.io/org/policies/index:test`)
pushes only that one. Pushing is refused while policy files have changes
that are not committed.

## Searching for policies

`policyctl index search` looks policies, policy sets and policy groups up in
the index of a collection. Words are searched in the ID, name, description,
path and tenet titles of each material; flags narrow the results further.

```console
policyctl index search sbom author
policyctl index search --attestation scan.intoto.json     # what can evaluate this attestation?
policyctl index search --kind policy --type https://slsa.dev/provenance/v1
policyctl index search --control OSPS-VM --format uri      # locators, one per line
policyctl index show slsa-builder-id                       # everything about one material
```

| Flag | Selects materials |
|------|-------------------|
| `-t, --type` | evaluating predicates of a type an attestation carries. Versions match as in-toto has them: `results@v1.6.7` finds what asks for `results@v1`. `--exact-types` requires identical strings |
| `-a, --attestation` | evaluating the predicate types of the attestation files given |
| `-k, --kind` | of a kind: `policy`, `set` or `group` |
| `-f, --framework` | checking controls of a framework, by its ID |
| `-c, --control` | checking a control, by its label or the start of it: `OSPS-AC-03`, `OSPS-AC` |
| `--signed` | that are signed |

`--format` writes the results as a `table`, as `json` or as `uri`: the
locator of each material pinned to the indexed commit, to reference it from
a policy set. The table fits the terminal, shortening names and paths that
do not; written to a pipe or a file it is whole. `index show` takes an ID
or a path and prints what is needed to use the material: the predicate
types it evaluates, the context values it reads, what it pulls in and what
uses it.

Both commands read the index of the community policies by default
(`ghcr.io/policylabs/policies/index:latest`), and only when it is signed by
the workflow that publishes it. `--index` names another index, as an OCI
reference or a file, and `--signer` the identities allowed to have signed
it. The signature of a signed index is always verified, and who signed it
is printed with the commit and date the index describes.

## License

Apache-2.0. See [LICENSE](./LICENSE).
