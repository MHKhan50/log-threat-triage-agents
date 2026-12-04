"""Local, read-only Python dependency inventory (SBOM-lite)."""
import re
from collections import defaultdict

NAME_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(.*)$")
CONSTRAINT_RE = re.compile(r"^(?:===|==|~=|!=|<=|>=|<|>)")

def normalize_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()

def build_inventory(requirements_text):
    packages, notes = [], []
    seen = defaultdict(list)
    for line_no, raw in enumerate(requirements_text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith(("-e ", "--editable ", "--index-url", "--extra-index-url", "-f ")):
            notes.append({"line": line_no, "note": "Non-package directive skipped", "entry": line})
            continue
        match = NAME_RE.match(line)
        if not match:
            notes.append({"line": line_no, "note": "Unparsed requirement", "entry": line})
            continue
        raw_name, suffix = match.groups()
        name = normalize_name(raw_name)
        suffix = suffix.strip()
        pinned_or_constrained = bool(CONSTRAINT_RE.match(suffix))
        item = {
            "name": name,
            "declared_name": raw_name,
            "version_specifier": suffix or None,
            "version_constrained": pinned_or_constrained,
            "line": line_no,
        }
        packages.append(item)
        seen[name].append(line_no)
    duplicates = {name: lines for name, lines in seen.items() if len(lines) > 1}
    unpinned = [item["name"] for item in packages if not item["version_constrained"]]
    return {
        "format": "SBOM-lite",
        "ecosystem": "PyPI",
        "packages": packages,
        "package_count": len(packages),
        "unversioned_or_unconstrained": sorted(set(unpinned)),
        "duplicates": duplicates,
        "notes": notes,
        "limitations": "Inventory only; not a vulnerability scan, dependency resolver, or proof of package safety.",
    }
