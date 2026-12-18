# Repo Content Updater

Manages files across repos in a GitHub org based on [custom properties](https://docs.github.com/en/organizations/managing-organization-settings/managing-custom-properties-for-repositories-in-your-organization).

Archived repositories are skipped by both the `license` and `managed-files` commands, including targeted `--repo` runs and `debug-repo`. Their custom properties can remain configured; no clone, file update, push, or PR is attempted.

## Manage Licenses

`repo-content-updater license --github-token ghp_xxx`

Applies a `LICENSE` template to all repos with the custom property `manage-license` set to `yes`. This is split out from the generic managed files so that the property can be set to required org wide and specific "yes" and "no" options (only) provided in a drop down, ensuring a repo either opts in or out of the license specifically.

## Manage Files

`repo-content-updater managed-files --github-token ghp_xxx`

Looks for the `managed-files` custom property on a repo, and parses out a comma separated list of files/groups to include. Files must be referenced by their name in the config file, and groups should be referenced by their group name, prefixed with `group:`.

For example, the value could be: `group:base,go-test`. This would pull in the base group of files and the go-test file.

Files listed under `default_files` are applied to every non-archived, non-fork repo whose name does not contain "private" or end in "-dos", even when the repo has no `managed-files` property. The only default is `dependabot-actions`. Each default is a bundle: the default file (its root) plus its `companion_files`. The root's `requires_paths` and `adoption_marker` decide for the whole bundle; companions do not carry markers.

- `dependabot-actions` renders the same `dependabot.yml` template as the explicit `dependabot` file, with manifest detection: every detected ecosystem (gomod, pip, npm, cargo, swift, docker, terraform, nuget) is enabled, plus `github-actions`. A repo with only workflows gets an Actions-only config. Docker, terraform and nuget manifests are found anywhere in the tree (outside `.git` and `node_modules`) and each directory that holds one is listed under `directories`; a root `*.sln` covers the whole tree for nuget only when the solution lists a C#, F# or VB project, and a Dockerfile counts only when one of its `FROM` lines has a literal tag or digest (Dependabot does not resolve `ARG` substitutions such as `FROM python:${PYTHON_VERSION}`). `var_overrides` such as `DEPENDABOT_GOMOD_DIRECTORY` or `DEPENDABOT_DOCKER_DIRECTORIES` are honoured. The github-actions entry uses the shared template policy: weekly on Tuesday, ungrouped. A marked file is never rewritten in a way that drops an ecosystem, directory or target branch it already configures: update entries the rendered template does not cover are merged in from the existing file, and identical duplicate blocks collapse while two blocks that share a key but configure it differently leave the file untouched. If detection fails for the repository, the default is skipped and an existing file is left as it is (an explicit `dependabot` keeps the full config); if one ecosystem fails, that ecosystem stays enabled.
- The npm entry in the `dependabot.yml` template ignores semver-major `@types/node` updates so the types stay on the Node runtime in use (Node 24); minor and patch updates still arrive.
- npm updates are grouped by default: one `global` group (`patterns: ["*"]`) puts every npm version update for a repo in a single PR. Set `DEPENDABOT_NPM_GROUP_UPDATES: "0"` in a repo's `var_overrides` to get one PR per package.

`dep-review`, the dependency review workflow (a license gate and the action's default severity gate, plus OSV scanning of the PR's lockfiles, including transitive dependencies), is not a default. It ships through `group:base`. Both jobs skip private repositories and repositories whose name ends in `-private`, because dependency review needs GitHub Code Security and OSV's SARIF upload is not available there.

`dep-review` was briefly a default after #224 and no longer is. Repos in `group:base` move from `fail-on-severity: high` back to the action's default of `low`. Repos outside `group:base` that received it as a default keep their existing copy, still set to `high`; rcu no longer updates it and no longer removes the legacy cursor-review files there. To fix such a repo, add `group:base` or `dep-review` to its `managed-files` property, which rewrites the file, or delete the file by hand.

Defaults require `.github/workflows` containing at least one `.yml`/`.yaml` file. Defaults are adopt-only: an existing root without the adoption marker line (`# <adoption_marker>`) is left untouched; a root carrying the marker is updated in place along with its companions; a new bundle is written only when the root and every companion path are absent. Each default root must declare a unique `adoption_marker`. Prefix an entry with `!` to opt out of a file, including a default; for example `!dependabot-actions`. An opt-out only stops rcu managing the file: an existing copy in the repo is not deleted. Opting out of any member of a default bundle, companions included, drops the whole bundle. Opting out of any file that writes the same repo path also opts out of the default, so `!dependabot` and `!go-dependabot` both opt out of `dependabot-actions`. A default is not added when an explicitly selected file writes the same repo path. Managed paths are only read, removed and written when every parent directory is a real directory inside the checkout.

### Artifact review (opt-in)

`dependency-artifact-review` is a separate, opt-in workflow. A trusted AI agent
reviews the published code changes of a Dependabot update for signs of malware
and for compatibility: the dependency name and new version must appear
literally on an added PR diff line, the old and new artifacts are fetched with
native tools and diffed (an action pinned to a vX, vX.Y or vX.Y.Z tag is
reviewed as the commits those tags resolve to at scan time, recorded in
`meta.json`; if the old version matches no removed tag, the oldest removed tag
is used; a tag that does not resolve fails closed, and branch pins are not
reviewed), and `meta.json` carries a script-computed facts list (the excluded,
binary and lockfile-change lists name at most 50 entries each): major version changes, the reviewed artifact per side,
resolved tag commits, total and agent diff sizes, the largest changed files,
files left out of the agent diff (tests, fixtures, type stubs, lockfiles,
`.github`, generated files by a leading-comment marker in the new
version) counted by reason and listed with size and reason, changed manifest or build
files (including `Cargo.toml`, `Cargo.lock`, `build.rs`, `PKG-INFO` and
`METADATA`), `Requires-Python` and `Requires-Dist` changes, named binary files,
and a best-effort list of other package version changes in the PR's npm, yarn,
Cargo, Poetry, uv, Pipfile and `go.sum` lockfile hunks (listed, not reviewed;
other lockfile formats are not parsed).
The agent writes its findings and a `## Compatibility` section on the
operational impact for maintainers, and must end with exactly this block (once,
within the last 10 non-empty lines; ordinary text may follow it):

```
MALWARE: clean|suspicious|malicious
MERGE: yes|no
REASON: <one short sentence>
```

Every run produces both verdicts. The result is one comment that ends with
`**Verdict:** Malware: ... | Merge: ...` (computed by the script, not taken from
the agent text) and a pass/fail check. `MERGE: no` is advisory and does not fail
the check. When at least one update was reviewed, a missing or malformed end
block fails closed (Malware `unknown`, Merge `no`, check fails), as do
`malicious` and `suspicious` unless warn-only. If every update is in another
ecosystem, the agent's block is not used: the check passes and both verdicts
read "not reviewed". It is **not** in
`default_files`, so it runs only in repos that opt in.

To enable it, add `dependency-artifact-review` (or
`group:dependency-artifact-review`) to the repo's `managed-files` property, for
example:

```
group:base,dependency-artifact-review
```

A repo that opts in can require the
`Dependency Artifact Review / dependency-artifact-review` check; no other
managed workflow uses that name.

Both jobs skip repositories whose name ends in `-private`; a skipped job reports
success, so a required check does not block merges there.

The workflow reads `CURSOR_API_KEY` from a Dependabot secret. Create it under
Settings > Secrets > Dependabot; without it, every reviewable PR fails without
a verdict. Manual `workflow_dispatch` runs read it from an Actions secret, so
the value must exist as both a Dependabot and an Actions secret.

## Config Format

```yaml
default_files:
  - dependabot-actions

groups:
  - name: base
    templates:
      - dep-review

  - name: go
    templates:
      - go-makefile
      - go-dependabot

files:
  - name: go-makefile
    template_name: go-makefile
    repo_path: Makefile

  - name: go-dependabot
    template_name: go-dependabot.yml
    repo_path: .github/dependabot.yml
    alternate_paths:
      - .github/dependabot.yaml

  - name: dependabot-actions
    template_name: dependabot.yml
    repo_path: .github/dependabot.yml
    adoption_marker: repo-content-updater:dependabot-actions
    alternate_paths:
      - .github/dependabot.yaml
    requires_paths:
      - .github/workflows

  - name: dep-review
    template_name: dependency-review.yml
    repo_path: .github/workflows/dependency-review.yml
    alternate_paths:
      - .github/workflows/dependency-review.yaml
```

`groups` allows combining multiple items from `files` into a single group, making it easier to reference in the custom property

`files` is where every supported template must be listed.

`default_files` lists files that are managed on every eligible repo unless the repo opts out with `!<name>` in its `managed-files` property. Opting out does not delete a file that is already in the repo. See above for detection, adoption and bundle rules.

### Managed companion scripts (canonical vs templates)

The dependency-artifact-review workflow ships companion scripts from `templates/` into consumer repos (`.github/scripts/`). **Canonical edit location:** `internal/workflowscripts/*` only (Python modules and the prompt). `make test` and `managed-files` run `sync_malware_formatter_templates.py` first, which **emit** byte-identical mirrors into `templates/` at apply time (formatter tests enforce sync). Generated `templates/github-scripts-init.py`, `templates/dcr-*.py`, `templates/dcr-prompt.md`, and the other sync companions are **gitignored** — do not commit or hand-edit them. The consumer package marker is canonical `internal/workflowscripts/github_scripts_init.py` (synced to `.github/scripts/__init__.py`). **Reviewable in git:** workflow YAML and `templates/GENERATED-FORMATTER-MIRRORS`. Edit canonical copies in `internal/workflowscripts/` only.

The legacy `dependency-cursor-review` bundle is retired. Its workflow and companion scripts are listed in the `dep-review` entry's `retired_paths`, so a sync removes them from repos that receive `dep-review` (through `group:base` or an explicit entry) and still carry them.

- `name` is the name to reference the file by in groups or in the custom property.
- `template_name` is the name of the template to use from the supplied templates directory
- `repo_path` is the path within the repo to place the file
- `alternate_paths` is a list of alternate/equivalent paths this template might have been named before being managed. These files will be renamed and updated to the latest version of the template, if present
- `adoption_marker` is required for every default file and must be unique. A default file is only updated when each existing copy contains the line `# <adoption_marker>`
- `requires_paths` is an optional list of repo-relative paths that must exist for this file to be applied as a default. A required directory must directly contain at least one `.yml` or `.yaml` file. Entries must be non-empty, relative, and must not contain `..`. This field is ignored for explicit selections.

## Bypass PR

Set the `repo-content-updater-bypass-pr` custom property to `true` on a repo to opt into direct commits to the target branch instead of opening a pull request. This property uses GitHub's boolean custom property type. When the property is absent or `false`, the default PR-based workflow is used.

This applies to both the `license` and `managed-files` commands.

## Repo Overrides

If you need to override any of the default settings on a per-repo basis, you can create a [.repo-content-updater.yaml](examples/.repo-content-updater.yaml) file in the root of the repo, and configure any overrides there. It must be present in the default branch of the repo to be loaded.

- `pr_target_branch` is the branch to target PRs against. This is the default branch by default, but if this is overridden in the repo, the branch will be created from and targeted against the supplied branch
- `assign_users` is a list of GitHub users to assign the PR to instead of the default review team. If set, the default review team will not be used. This can be used (if desired) in combination with the `assign_group` field of the repo config file
- `assign_group` is a group to assign the created PRs to. This can be used (if desired) in combination with the `assign_users` field of the repo config file
- `commit_prefix` will set a common prefix on any commits generated by this tool.
- `var_overrides` will override the default values for templates with values supplied here

### Chia Python package index

The shared Dependabot template declares the anonymous `chia-pypi` Python
registry at `https://pypi.chia.net/simple/` and enables it for pip updates.
It also declares and references `chia-downloads` at
`https://download.chia.net/simple/`: the index links wheel files and redirects
missing package lookups to that host. Both hosts must be allowed by Dependabot's
proxy. The downloads host serves files, not a browsable package index; it is
declared so those requests are allowed.
Public PyPI remains available; no credentials or per-repository override are
required. Dependabot requires registries to be declared in its own configuration
to allow network access, even when they do not require authentication. Listing
`registries` on a pip update disables manifest code execution, so that entry
sets `insecure-external-code-execution: allow`. See
[GitHub's registry access documentation](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/manage-your-dependency-security/configure-access-to-private-registries)
and [`insecure-external-code-execution`](https://docs.github.com/en/code-security/dependabot/dependabot-version-updates/configuration-options-for-the-dependabot.yml-file#insecure-external-code-execution).
