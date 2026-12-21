<!-- SPDX-License-Identifier: MIT -->
# Zenolith plugin catalog

The official catalog of [Zenolith](https://github.com/dotnomi/zenolith) plugins. Zenolith reads it
in **Settings → Plugins → Install from Repository…** from
`https://dotnomi.github.io/zenolith-plugin-catalog/catalog.json`.

Every plugin version here was reviewed by a maintainer before it was listed. A plugin installed
from this catalog is only ever updated to versions listed here: a new release that nobody
approved, even one from a stolen account, reaches no one. Versions can be withdrawn
([`blocked.json`](blocked.json)); Zenolith then stops loading them and tells its users why.

- [For users](#for-users)
- [Listing a plugin](#listing-a-plugin)
- [The review](#the-review)
- [Rules](#rules)
- [An entry](#an-entry)
- [How the repository works](#how-the-repository-works)

## For users

The catalog is turned on in Zenolith from the start; it can be turned off in the same dialog.
Each plugin shows whether its source code is public. A review lowers the risk, but it cannot rule
out everything, above all for plugins whose source code is not public: plugins run inside Zenolith
with your rights. To report a plugin that harms its users, see [SECURITY.md](SECURITY.md).

## Listing a plugin

1. Build the plugin from the SDK's template
   ([`sdk/examples/hello`](https://github.com/dotnomi/zenolith/tree/main/sdk/examples/hello)) and
   publish a release with its workflow: it attaches `<id>-<version>.zenplugin`, its `.sha256`, and
   attests where the package was built.
2. Add `plugins/<id>.json` ([An entry](#an-entry)). `zenplugin.py check --json <package>` of the SDK
   prints the facts a version needs.
3. Open a pull request and fill in its template. The check runs on it and writes its findings
   (checksum, package, attestation, what the library imports) into the summary of the job.

After that, the bot of this repository proposes each new release of your repository as a pull
request. A maintainer looks at the changes since the last approved version and merges it; only
then do users get the update. Without a public repository for releases, add new versions with a
pull request yourself.

## The review

- **Four eyes.** Every change needs the approval of a maintainer (`CODEOWNERS`, branch protection):
  nothing is listed or updated on the author's word alone. Nobody approves their own plugin.
- **Open source plugins.** The maintainer reads the source code at the tag of the release (for an
  update: the changes since the last approved version). The attestation proves that the package was
  built from that code by GitHub Actions in the plugin's repository, so the review covers what users
  install.
- **Closed source plugins** can be listed too. The entry says `"source": "closed"`, and Zenolith
  tells users that the source code is not public. Each version is reviewed as a package: what the
  library imports (the check lists it, and flags network access, starting programs, loading code and
  the like), how it behaves when it runs, and on request the source code, which the author shares
  with the maintainers privately (for example read access to a private repository; it is not
  published). The author gives a `contact` that the maintainers can reach.
- Maintainers may ask questions, ask for changes, or decline a plugin.

## Rules

A listed plugin

- does what its description says, and nothing hidden;
- sends nothing anywhere without telling the user first, and says in its description if it uses
  the network at all;
- does not collect data about its users, show ads, mine, or install other software;
- does not hide its code (obfuscation) or download code to run later;
- names its license (any license is fine, see Zenolith's `PLUGIN-EXCEPTION.md`) and its author;
- keeps its approved versions: a published package is never replaced, a fix is a new version.

A plugin that breaks these rules is withdrawn.

## An entry

`plugins/org.example.hello.json`:

```json
{
  "id": "org.example.hello",
  "name": "Hello",
  "description": "Shows how a plugin adds an adjustment and a command.",
  "author": "Example Author",
  "license": "MIT",
  "homepage": "https://example.org/hello",
  "source": "open",
  "repository": "example/hello",
  "versions": [
    {
      "version": "1.0.0",
      "api": "1.0",
      "architectures": ["x86_64", "aarch64"],
      "url": "https://github.com/example/hello/releases/download/v1.0.0/org.example.hello-1.0.0.zenplugin",
      "sha256": "…"
    }
  ]
}
```

| Key | |
|---|---|
| `id`, `name`, `description`, `author`, `license` | Required; as in `manifest.json` |
| `source` | `open` or `closed` |
| `repository` | GitHub repository (`owner/name`) whose releases carry the packages; required for open source, where it is also the source code |
| `homepage` | Optional, https |
| `contact` | Closed source: how the maintainers reach the author. Not published in `catalog.json` |
| `versions` | Every approved version: `version`, `api`, `architectures`, `url` (https) and `sha256` of the package |

Withdrawn versions go into `blocked.json`, by `id` (with `version`: only that one) or by `sha256`,
always with a `reason`:

```json
[{ "id": "org.example.bad", "version": "2.0.1", "reason": "Sends opened images to a server." }]
```

## How the repository works

| | |
|---|---|
| `tools/catalog.py check` | Checks the entries and downloads new versions (the check of each pull request) |
| `tools/catalog.py build` | Writes `catalog.json`; published on GitHub Pages when `main` changes |
| `tools/catalog.py propose` | Turns new releases into pull requests (once a day) |

The catalog can be forked: the same files and workflows make another catalog, which users add in
Zenolith as `owner/name`. Such catalogs are not reviewed by the maintainers of Zenolith, and
Zenolith says so.

The tools and workflows are MIT, the entries (`plugins/`, `blocked.json`) CC0-1.0.
