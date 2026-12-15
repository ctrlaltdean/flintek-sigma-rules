#!/usr/bin/env python3
"""Generate a plain-text IOC INDEX.md for each rules/<campaign>/ folder,
extracted directly from that folder's Sigma YAML detection blocks.

Usage: python3 generate_ioc_index.py <repo_path> [--only=campaign1,campaign2] [--skip=campaign1]

Requires pyyaml (pip install pyyaml in a venv - this host's base python3
lacks it; `python3 -m venv .venv && .venv/bin/pip install pyyaml` works).

Skips folders where no IOC-looking field (ip/domain/hash/url/image/etc, see
IOC_FIELD_HINTS) is found in any detection selection - those are usually
behavioral/correlation rules (e.g. a log-message regex or a build-string
field) with no discrete indicator list. Write a short manual placeholder
note for those instead of leaving them with no INDEX.md at all.
"""
import sys
import yaml
from pathlib import Path

IOC_FIELD_HINTS = [
    "ip", "domain", "query", "uri", "url", "hash", "hashes", "sha256", "sha1",
    "md5", "image", "commandline", "parentimage", "destination", "source",
    "filename", "targetfilename", "originalfilename", "registry", "dns",
]

def walk_values(node, out):
    if isinstance(node, dict):
        for v in node.values():
            walk_values(v, out)
    elif isinstance(node, list):
        for item in node:
            walk_values(item, out)
    elif isinstance(node, (str, int, float)):
        out.append(str(node))

def extract_iocs_from_rule(doc):
    detection = doc.get("detection", {})
    results = {}
    for sel_name, sel_body in detection.items():
        if sel_name == "condition" or not isinstance(sel_body, dict):
            continue
        for field, value in sel_body.items():
            base_field = field.split("|")[0]
            if not any(h in base_field.lower() for h in IOC_FIELD_HINTS):
                continue
            vals = []
            walk_values(value, vals)
            if vals:
                results.setdefault(base_field, [])
                for v in vals:
                    if v not in results[base_field]:
                        results[base_field].append(v)
    return results

def load_yaml_docs(path):
    try:
        docs = list(yaml.safe_load_all(path.read_text()))
    except Exception as e:
        print(f"  WARN: failed to parse {path}: {e}", file=sys.stderr)
        return []
    return [d for d in docs if isinstance(d, dict)]

def generate_index(campaign_dir: Path) -> str:
    lines = [f"# {campaign_dir.name} — IOC Index\n",
             "Auto-extracted from this folder's Sigma `detection` blocks. "
             "Plain-text reference only — see each `.yml` for full rule logic, "
             "`falsepositives`, and `references`.\n"]
    yml_files = sorted(campaign_dir.glob("*.yml")) + sorted(campaign_dir.glob("*.yaml"))
    if not yml_files:
        return ""
    any_content = False
    all_refs = []
    for yml_path in yml_files:
        for doc in load_yaml_docs(yml_path):
            title = doc.get("title", yml_path.stem)
            refs = doc.get("references", [])
            if isinstance(refs, str):
                refs = [refs]
            for r in refs:
                if r not in all_refs:
                    all_refs.append(r)
            iocs = extract_iocs_from_rule(doc)
            if not iocs:
                continue
            any_content = True
            lines.append(f"## {yml_path.name} — {title}\n")
            for field, values in iocs.items():
                lines.append(f"**{field}:**")
                for v in values:
                    lines.append(f"- `{v}`")
                lines.append("")
    if not any_content:
        return ""
    if all_refs:
        lines.append("## Sources\n")
        for r in all_refs:
            lines.append(f"- {r}")
        lines.append("")
    return "\n".join(lines)

def main():
    repo_path = Path(sys.argv[1])
    only = None
    skip = set()
    for arg in sys.argv[2:]:
        if arg.startswith("--only="):
            only = set(arg.split("=", 1)[1].split(","))
        elif arg.startswith("--skip="):
            skip = set(arg.split("=", 1)[1].split(","))
    rules_dir = repo_path / "rules"
    written, skipped_empty, skipped_explicit = [], [], []
    for campaign_dir in sorted(rules_dir.iterdir()):
        if not campaign_dir.is_dir():
            continue
        name = campaign_dir.name
        if only and name not in only:
            continue
        if name in skip:
            skipped_explicit.append(name)
            continue
        content = generate_index(campaign_dir)
        if not content:
            skipped_empty.append(name)
            continue
        (campaign_dir / "INDEX.md").write_text(content)
        written.append(name)
    print(f"Written: {len(written)}")
    for n in written:
        print(f"  + {n}")
    print(f"Skipped (no extractable IOCs - write a manual placeholder note): {len(skipped_empty)}")
    for n in skipped_empty:
        print(f"  - {n}")
    if skipped_explicit:
        print(f"Skipped (explicit): {skipped_explicit}")

if __name__ == "__main__":
    main()
