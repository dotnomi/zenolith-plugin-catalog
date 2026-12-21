#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Checks, builds and updates the official Zenolith plugin catalog.

    catalog.py check [--base <git ref>] [--report <file>]
        Checks every entry in plugins/ and blocked.json. Versions that are new since <base> (all
        without --base) are downloaded: checksum, package (zenplugin.py check), the facts in the
        entry, where it was built (gh attestation verify, open source only) and what the
        libraries import. The findings go to <file> as Markdown, for the review.
    catalog.py build [-o <folder>]
        Writes <folder>/catalog.json (default: site/) from plugins/ and blocked.json.
    catalog.py propose [--push]
        Looks for releases of the listed repositories that the catalog does not have yet, checks
        them and adds them to the entry. With --push: one branch and pull request per release.

Needs zenplugin.py of the Zenolith SDK (--zenplugin or $ZENPLUGIN) to check packages, and the gh
command (logged in, or $GH_TOKEN) for attestations, releases and pull requests.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGINS = ROOT / "plugins"
BLOCKED = ROOT / "blocked.json"
CATALOG_NAME = "Zenolith Plugins"

ID = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)+$")
VERSION = re.compile(r"^\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?$")
API = re.compile(r"^\d+\.\d+$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
REPOSITORY = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100}$")
ARCHITECTURES = {"x86_64", "aarch64", "i386", "arm", "riscv64", "ppc64"}
MAX_PACKAGE = 256 << 20

ENTRY_KEYS = {"id", "name", "description", "author", "license", "homepage", "source", "repository",
              "contact", "versions"}
VERSION_KEYS = {"version", "api", "architectures", "url", "sha256"}
BLOCKED_KEYS = {"id", "version", "sha256", "reason"}

# Imports that a reviewer has to look at: what the plugin does with them must be explained.
SUSPICIOUS = {
    "network": {"socket", "connect", "bind", "listen", "accept", "accept4", "send", "sendto", "sendmsg",
                "recv", "recvfrom", "recvmsg", "getaddrinfo", "gethostbyname", "gethostbyname2"},
    "programs": {"fork", "vfork", "clone", "clone3", "execve", "execv", "execvp", "execvpe", "execl",
                 "execlp", "execle", "fexecve", "system", "popen", "posix_spawn", "posix_spawnp"},
    "loading code": {"dlopen", "dlmopen", "dlsym", "dlvsym", "mprotect", "mmap", "memfd_create"},
    "other processes": {"ptrace", "process_vm_readv", "process_vm_writev", "kill"},
    "rights": {"setuid", "setgid", "seteuid", "setegid", "setreuid", "setresuid", "capset", "chroot"},
}
SUSPICIOUS_PREFIXES = {"network": ("curl_", "SSL_", "g_socket", "soup_")}


class Problems:
    def __init__(self):
        self.errors = []
        self.notes = []

    def error(self, where, text):
        self.errors.append(f"{where}: {text}")

    def note(self, text):
        self.notes.append(text)


def load_json(path, problems):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        problems.error(path.relative_to(ROOT).as_posix(), f"not valid JSON ({e})")
        return None


def is_https(url):
    return isinstance(url, str) and url.startswith("https://") and " " not in url


# --- Checking the entries ---------------------------------------------------------------------

def check_entry(path, entry, problems):
    where = path.relative_to(ROOT).as_posix()
    if not isinstance(entry, dict):
        problems.error(where, "an entry is a JSON object")
        return
    for key in sorted(set(entry) - ENTRY_KEYS):
        problems.error(where, f"unknown key \"{key}\"")
    for key in ("id", "name", "description", "author", "license", "source"):
        if not isinstance(entry.get(key), str) or not entry[key].strip():
            problems.error(where, f"\"{key}\" is required")
    plugin_id = entry.get("id", "")
    if isinstance(plugin_id, str) and not ID.match(plugin_id):
        problems.error(where, "\"id\" is lower case, like org.example.hello")
    if path.name != f"{plugin_id}.json":
        problems.error(where, f"the file is named after the ID: plugins/{plugin_id}.json")
    if entry.get("source") not in ("open", "closed"):
        problems.error(where, "\"source\" is \"open\" or \"closed\"")
    repository = entry.get("repository")
    if repository is not None and not (isinstance(repository, str) and REPOSITORY.match(repository)):
        problems.error(where, "\"repository\" is a GitHub repository as owner/name")
    if entry.get("source") == "open" and not repository:
        problems.error(where, "an open source plugin names its \"repository\"")
    if entry.get("source") == "closed" and not entry.get("contact"):
        problems.error(where, "a closed source plugin names a \"contact\" for the maintainers")
    if "homepage" in entry and not is_https(entry["homepage"]):
        problems.error(where, "\"homepage\" is an https address")
    versions = entry.get("versions")
    if not isinstance(versions, list) or not versions:
        problems.error(where, "\"versions\" lists at least one version")
        return
    seen = set()
    for v in versions:
        check_version(where, v, problems)
        if isinstance(v, dict):
            if v.get("version") in seen:
                problems.error(where, f"version {v.get('version')} is listed twice")
            seen.add(v.get("version"))


def check_version(where, v, problems):
    if not isinstance(v, dict):
        problems.error(where, "a version is a JSON object")
        return
    label = f"{where} {v.get('version', '?')}"
    for key in sorted(set(v) - VERSION_KEYS):
        problems.error(label, f"unknown key \"{key}\"")
    if not isinstance(v.get("version"), str) or not VERSION.match(v["version"]):
        problems.error(label, "\"version\" looks like 1.2.0")
    if not isinstance(v.get("api"), str) or not API.match(v["api"]):
        problems.error(label, "\"api\" looks like 1.0")
    archs = v.get("architectures")
    if not isinstance(archs, list) or not archs or any(a not in ARCHITECTURES for a in archs):
        problems.error(label, f"\"architectures\" lists some of {', '.join(sorted(ARCHITECTURES))}")
    if not is_https(v.get("url")):
        problems.error(label, "\"url\" is the https address of the package")
    if not isinstance(v.get("sha256"), str) or not SHA256.match(v["sha256"]):
        problems.error(label, "\"sha256\" is the checksum in lower-case hex")


def check_blocked(blocked, problems):
    if not isinstance(blocked, list):
        problems.error("blocked.json", "a list of withdrawn versions")
        return
    for b in blocked:
        if not isinstance(b, dict) or not (b.get("id") or b.get("sha256")):
            problems.error("blocked.json", "each entry names an \"id\" or a \"sha256\"")
            continue
        for key in sorted(set(b) - BLOCKED_KEYS):
            problems.error("blocked.json", f"unknown key \"{key}\"")
        if "sha256" in b and not SHA256.match(str(b["sha256"])):
            problems.error("blocked.json", f"{b['sha256']}: not a checksum")
        if not isinstance(b.get("reason"), str) or not b["reason"].strip():
            problems.error("blocked.json", "each entry gives a \"reason\" (users see it)")


def entries(problems):
    result = []
    for path in sorted(PLUGINS.glob("*.json")):
        entry = load_json(path, problems)
        if entry is not None:
            check_entry(path, entry, problems)
            result.append((path, entry))
    for path in sorted(PLUGINS.iterdir()) if PLUGINS.is_dir() else []:
        if path.suffix != ".json" and path.name != "README.md":
            problems.error(path.relative_to(ROOT).as_posix(), "plugins/ only holds <id>.json files")
    return result


def versions_at(base):
    """(id, version) → sha256 of the entries at git ref `base`."""
    known = {}
    try:
        names = subprocess.run(["git", "-C", str(ROOT), "ls-tree", "--name-only", f"{base}:plugins"],
                               check=True, capture_output=True, text=True).stdout.split()
    except subprocess.CalledProcessError:
        return known
    for name in names:
        if not name.endswith(".json"):
            continue
        try:
            text = subprocess.run(["git", "-C", str(ROOT), "show", f"{base}:plugins/{name}"],
                                  check=True, capture_output=True, text=True).stdout
            entry = json.loads(text)
            for v in entry.get("versions", []):
                known[(entry.get("id"), v.get("version"))] = v.get("sha256")
        except (subprocess.CalledProcessError, ValueError, AttributeError):
            continue
    return known


# --- Checking packages ------------------------------------------------------------------------

def download(url, target):
    request = urllib.request.Request(url, headers={"User-Agent": "zenolith-plugin-catalog"})
    with urllib.request.urlopen(request, timeout=60) as response, open(target, "wb") as out:
        size = 0
        while chunk := response.read(1 << 16):
            size += len(chunk)
            if size > MAX_PACKAGE:
                raise ValueError("larger than 256 MiB")
            out.write(chunk)


def zenplugin_facts(zenplugin, package):
    if not zenplugin:
        raise RuntimeError("zenplugin.py of the Zenolith SDK is needed (--zenplugin or $ZENPLUGIN)")
    result = subprocess.run([sys.executable, "-I", zenplugin, "check", "--json", str(package)],
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise ValueError(result.stderr.strip() or "not a valid plugin package")
    return json.loads(result.stdout)


def attestation(package, repository):
    """True/False whether GitHub attests that `repository` built `package`, None if unknown."""
    try:
        result = subprocess.run(["gh", "attestation", "verify", str(package), "--repo", repository],
                                capture_output=True, text=True)
    except FileNotFoundError:
        return None, "gh is not installed"
    lines = [line.strip() for line in (result.stdout + result.stderr).splitlines() if line.strip()]
    errors = [line for line in lines if "error" in line.lower() or "fail" in line.lower()]
    return result.returncode == 0, (errors or lines or [""])[0]


def elf_imports(data):
    """(needed libraries, undefined dynamic symbols) of an ELF shared library."""
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    bits = {1: 32, 2: 64}.get(data[4])
    order = {1: "<", 2: ">"}.get(data[5])
    if not bits or not order:
        raise ValueError("unknown ELF class")
    if bits == 64:
        shoff, = struct.unpack_from(order + "Q", data, 0x28)
        shentsize, shnum = struct.unpack_from(order + "HH", data, 0x3A)
    else:
        shoff, = struct.unpack_from(order + "I", data, 0x20)
        shentsize, shnum = struct.unpack_from(order + "HH", data, 0x2E)
    sections = []
    for i in range(shnum):
        base = shoff + i * shentsize
        if bits == 64:
            _, stype, _, _, offset, size, link, _, _, entsize = struct.unpack_from(order + "IIQQQQIIQQ", data, base)
        else:
            _, stype, _, _, offset, size, link, _, _, entsize = struct.unpack_from(order + "IIIIIIIIII", data, base)
        sections.append((stype, offset, size, link, entsize))

    def string(table, at):
        _, offset, size, _, _ = sections[table]
        end = data.find(b"\0", offset + at, offset + size)
        return data[offset + at:end].decode("utf-8", "replace")

    needed, imported = [], set()
    for stype, offset, size, link, entsize in sections:
        if stype == 11 and entsize:  # SHT_DYNSYM
            for at in range(offset + entsize, offset + size, entsize):  # 0 is the null symbol
                if bits == 64:
                    name, _, _, shndx, _, _ = struct.unpack_from(order + "IBBHQQ", data, at)
                else:
                    name, _, _, _, _, shndx = struct.unpack_from(order + "IIIBBH", data, at)
                if shndx == 0 and name:
                    imported.add(string(link, name).split("@")[0])
        elif stype == 6 and entsize:  # SHT_DYNAMIC
            for at in range(offset, offset + size, entsize):
                tag, value = struct.unpack_from(order + ("qQ" if bits == 64 else "iI"), data, at)
                if tag == 0:
                    break
                if tag == 1:  # DT_NEEDED
                    needed.append(string(link, value))
    return needed, sorted(imported)


def flag(symbol):
    for kind, names in SUSPICIOUS.items():
        if symbol in names:
            return kind
    for kind, prefixes in SUSPICIOUS_PREFIXES.items():
        if symbol.startswith(prefixes):
            return kind
    return None


def review_package(entry, version, zenplugin, problems, report):
    label = f"{entry['id']} {version['version']}"
    report.append(f"### {entry['name']} {version['version']} (`{entry['id']}`)\n")
    report.append(f"- Source code: {'public, ' + entry.get('repository', '') if entry['source'] == 'open' else '**not public**'}")
    report.append(f"- Package: {version['url']}")
    with tempfile.TemporaryDirectory() as folder:
        package = pathlib.Path(folder) / "package.zenplugin"
        try:
            download(version["url"], package)
        except (OSError, ValueError) as e:
            problems.error(label, f"the package could not be downloaded: {e}")
            report.append(f"- ❌ Download failed: {e}\n")
            return
        sha = hashlib.sha256(package.read_bytes()).hexdigest()
        if sha != version["sha256"]:
            problems.error(label, f"the package has the checksum {sha}, the entry says {version['sha256']}")
            report.append("- ❌ The checksum does not match\n")
            return
        report.append("- ✅ Checksum matches")
        try:
            facts = zenplugin_facts(zenplugin, package)
        except (RuntimeError, ValueError) as e:
            problems.error(label, str(e))
            report.append(f"- ❌ {e}\n")
            return
        for key, expected in (("id", entry["id"]), ("version", version["version"]), ("api", version["api"])):
            if facts.get(key) != expected:
                problems.error(label, f"the package says {key} {facts.get(key)!r}, the entry {expected!r}")
        if sorted(facts.get("architectures", [])) != sorted(version["architectures"]):
            problems.error(label, f"the package is built for {', '.join(facts.get('architectures', []))}, "
                                  f"the entry says {', '.join(version['architectures'])}")
        report.append(f"- Package: {facts.get('name')} {facts.get('version')}, API {facts.get('api')}, "
                      f"{', '.join(facts.get('architectures', []))}, license {facts.get('license') or '–'}")
        if entry["source"] == "open":
            ok, text = attestation(package, entry["repository"])
            if ok:
                report.append(f"- ✅ Built by GitHub Actions in {entry['repository']} (attestation)")
            elif ok is None:
                report.append(f"- ⚠ Attestation not checked: {text}")
            else:
                problems.error(label, f"GitHub does not attest that {entry['repository']} built this package")
                report.append(f"- ❌ No attestation from {entry['repository']}: {text}")
        with zipfile.ZipFile(package) as archive:
            for name in sorted(archive.namelist()):
                if not (name.startswith("lib/") and name.count("/") == 2 and not name.endswith("/")):
                    continue
                try:
                    needed, imported = elf_imports(archive.read(name))
                except (ValueError, struct.error, IndexError) as e:
                    problems.error(label, f"{name}: {e}")
                    continue
                flagged = {}
                for symbol in imported:
                    if (kind := flag(symbol)):
                        flagged.setdefault(kind, []).append(symbol)
                other = [s for s in imported if not s.startswith("zen_") and not flag(s)]
                report.append(f"- `{name}`: needs {', '.join(needed) or 'no libraries'}; "
                              f"{sum(s.startswith('zen_') for s in imported)} Zenolith functions, {len(other)} others")
                for kind, symbols in sorted(flagged.items()):
                    report.append(f"  - ⚠ **{kind}**: {', '.join(symbols)} – the author has to explain this")
                if other:
                    report.append(f"  <details><summary>Other imports</summary>{', '.join(other)}</details>")
    report.append("")


def command_check(args):
    problems = Problems()
    listed = entries(problems)
    blocked = load_json(BLOCKED, problems)
    if blocked is not None:
        check_blocked(blocked, problems)
    known = versions_at(args.base) if args.base else {}
    report = ["## Catalog check\n"]
    ids = [e.get("id") for _, e in listed if isinstance(e, dict)]
    for plugin_id in {i for i in ids if ids.count(i) > 1}:
        problems.error("plugins", f"{plugin_id} is listed twice")
    checked = 0
    if not problems.errors:
        for _, entry in listed:
            for version in entry["versions"]:
                old = known.get((entry["id"], version["version"]))
                if old == version["sha256"]:
                    continue
                if old is not None:
                    problems.error(f"{entry['id']} {version['version']}",
                                   "an approved version is never changed: add a new version instead")
                    continue
                review_package(entry, version, args.zenplugin, problems, report)
                checked += 1
    if checked == 0:
        report.append("No new versions to check.\n")
    if problems.errors:
        report.append("## Problems\n")
        report.extend(f"- ❌ {e}" for e in problems.errors)
    if args.report:
        pathlib.Path(args.report).write_text("\n".join(report) + "\n", encoding="utf-8")
    for e in problems.errors:
        print(f"error: {e}", file=sys.stderr)
    print(f"{len(listed)} plugins, {checked} new versions checked, {len(problems.errors)} problems")
    return 1 if problems.errors else 0


# --- Building catalog.json --------------------------------------------------------------------

def version_key(text):
    numbers = re.match(r"^(\d+(?:\.\d+)*)(.*)$", text)
    parts = tuple(int(p) for p in numbers.group(1).split(".")) if numbers else ()
    return parts, numbers.group(2) == "" if numbers else False, text


def command_build(args):
    problems = Problems()
    listed = entries(problems)
    blocked = load_json(BLOCKED, problems)
    if blocked is not None:
        check_blocked(blocked, problems)
    if problems.errors:
        for e in problems.errors:
            print(f"error: {e}", file=sys.stderr)
        return 1
    plugins = []
    for _, entry in sorted(listed, key=lambda e: e[1]["id"]):
        entry = dict(entry)
        entry.pop("contact", None)  # for the maintainers only
        entry["versions"] = sorted(entry["versions"], key=lambda v: version_key(v["version"]), reverse=True)
        plugins.append(entry)
    catalog = {"format": 1, "name": CATALOG_NAME, "plugins": plugins, "blocked": blocked}
    out = pathlib.Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    (out / "catalog.json").write_text(json.dumps(catalog, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{out / 'catalog.json'}: {len(plugins)} plugins, {len(blocked)} withdrawn")
    return 0


# --- Proposing new releases -------------------------------------------------------------------

def gh(*arguments, check=True):
    return subprocess.run(["gh", *arguments], check=check, capture_output=True, text=True)


def latest_release(repository):
    result = gh("api", f"repos/{repository}/releases/latest", check=False)
    if result.returncode != 0:
        return None
    return json.loads(result.stdout)


def command_propose(args):
    problems = Problems()
    listed = entries(problems)
    if problems.errors:
        for e in problems.errors:
            print(f"error: {e}", file=sys.stderr)
        return 1
    proposed = 0
    for path, entry in listed:
        repository = entry.get("repository")
        release = latest_release(repository) if repository else None
        if not release or release.get("draft") or release.get("prerelease"):
            continue
        tag = release.get("tag_name", "")
        version = tag[1:] if tag.startswith("v") else tag
        if any(v["version"] == version for v in entry["versions"]):
            continue
        newest = max(entry["versions"], key=lambda v: version_key(v["version"]))
        if version_key(version) <= version_key(newest["version"]):
            continue
        assets = {a["name"]: a["browser_download_url"] for a in release.get("assets", [])}
        packages = [name for name in assets if name.endswith(".zenplugin")]
        if len(packages) != 1 or packages[0] + ".sha256" not in assets:
            print(f"{entry['id']} {version}: the release needs one .zenplugin and its .sha256", file=sys.stderr)
            continue
        branch = f"update/{entry['id']}-{version}"
        if args.push and gh("api", f"repos/{{owner}}/{{repo}}/branches/{branch}", check=False).returncode == 0:
            continue  # proposed before
        with tempfile.TemporaryDirectory() as folder:
            package = pathlib.Path(folder) / packages[0]
            try:
                download(assets[packages[0]], package)
                facts = zenplugin_facts(args.zenplugin, package)
            except (OSError, ValueError, RuntimeError) as e:
                print(f"{entry['id']} {version}: {e}", file=sys.stderr)
                continue
        new = {"version": version, "api": facts["api"], "architectures": facts["architectures"],
               "url": assets[packages[0]], "sha256": facts["sha256"]}
        entry["versions"].append(new)
        text = json.dumps(entry, indent=2, ensure_ascii=False) + "\n"
        print(f"{entry['id']}: proposing {version}")
        proposed += 1
        if not args.push:
            path.write_text(text, encoding="utf-8")
            continue
        git = ["git", "-C", str(ROOT)]
        subprocess.run([*git, "switch", "-c", branch, "origin/main"], check=True)
        path.write_text(text, encoding="utf-8")
        subprocess.run([*git, "add", str(path)], check=True)
        subprocess.run([*git, "commit", "-m", f"Add {entry['name']} {version}"], check=True)
        subprocess.run([*git, "push", "origin", branch], check=True)
        body = (f"{repository} released [{tag}]({release.get('html_url')}).\n\n"
                f"Nothing reaches users until a maintainer reviews the changes since the last approved "
                f"version and merges this. The check runs on this branch (see Checks).")
        gh("pr", "create", "--base", "main", "--head", branch, "--title", f"Add {entry['name']} {version}", "--body", body)
        # Pull requests made with the workflow's token start no workflows; this one may.
        gh("workflow", "run", "check.yml", "--ref", branch, check=False)
        subprocess.run([*git, "switch", "main"], check=True)
    print(f"{proposed} new releases proposed")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--zenplugin", default=os.environ.get("ZENPLUGIN"), help="path of zenplugin.py")
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check", help="check the entries and new versions")
    c.add_argument("--base", help="git ref: only versions added since are downloaded")
    c.add_argument("--report", help="write the findings as Markdown")
    b = sub.add_parser("build", help="write catalog.json")
    b.add_argument("-o", "--output", default=str(ROOT / "site"))
    p = sub.add_parser("propose", help="add new releases of the listed repositories")
    p.add_argument("--push", action="store_true", help="push a branch and open a pull request for each")
    args = parser.parse_args()
    return {"check": command_check, "build": command_build, "propose": command_propose}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
