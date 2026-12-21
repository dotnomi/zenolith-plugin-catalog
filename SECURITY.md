<!-- SPDX-License-Identifier: MIT -->
# Reporting a bad plugin

If a plugin in this catalog harms its users (it sends data away, damages files, hides what it
does, or a version was not made by its author), report it privately:
[report a vulnerability](https://github.com/dotnomi/zenolith-plugin-catalog/security/advisories/new).

The maintainers withdraw the version in `blocked.json`. Zenolith then stops loading it from its
next start and tells its users once, with the reason. Please do not open a public issue for this.
