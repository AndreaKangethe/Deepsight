"""Check that the protected authentication code is unchanged; no secret values are printed.

Protected scope: login, sessions, tokens, passwords, roles and access control.

Usage (run from the project root):
  python scripts/check_scope.py                      compare with qa/protected-scope-baseline.json (no archive needed)
  python scripts/check_scope.py --write-baseline     record the current code as the baseline (a deliberate, reviewed act)
  python scripts/check_scope.py <1.0.2-archive.zip>  original mode: compare with the supplied archive
"""
import ast
import hashlib
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT / "qa" / "protected-scope-baseline.json"
PROTECTED = {"app/security.py": ["hash_password", "verify_password", "make_token", "current_user", "require"],
             "app/api.py": ["login", "me", "roles", "users", "create_user", "patch_user"],
             "app/main.py": ["ensure_admin"]}
JS_FUNCTIONS = ["function loginView()", "function logout()", "async function boot()"]


def _norm(text: str) -> str:
    """Whitespace-insensitive, Python-version-independent form of a code segment."""
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


def _function_source(source: str, name: str) -> str:
    tree = ast.parse(source)
    node = next(n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)
    lines = source.splitlines()
    start = min([node.lineno] + [d.lineno for d in node.decorator_list]) - 1  # include decorators (routes, dependencies)
    return _norm("\n".join(lines[start:node.end_lineno]))


def _js_function(text: str, start: str) -> str:
    """A top-level function runs from its signature to the first closing brace in column 0."""
    begin = text.index(start)
    return _norm(text[begin:text.index("\n}\n", begin) + 2])


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def current_digests(read) -> dict:
    """`read(path)` returns the text of a project file."""
    out = {}
    for file, names in PROTECTED.items():
        source = read(file)
        for name in names:
            out[f"{file}:{name}"] = _digest(_function_source(source, name))
    js = read("app/static/app.js")
    for start in JS_FUNCTIONS:
        out[start] = _digest(_js_function(js, start))
    return out


def main(argv):
    if "--write-baseline" in argv:
        digests = current_digests(lambda p: (ROOT / p).read_text())
        BASELINE.write_text(json.dumps(digests, indent=2) + "\n")
        print(f"Baseline written to {BASELINE.relative_to(ROOT)} ({len(digests)} entries)")
        return 0
    archive = next((a for a in argv if not a.startswith("--")), None)
    here = current_digests(lambda p: (ROOT / p).read_text())
    if archive:
        with zipfile.ZipFile(archive) as z:
            reference = current_digests(lambda p: z.read("asivm/" + p).decode())
    else:
        if not BASELINE.exists():
            print(f"No baseline at {BASELINE}; pass the 1.0.2 archive or run --write-baseline", file=sys.stderr)
            return 2
        reference = json.loads(BASELINE.read_text())
    results = {k: here.get(k) == reference.get(k) for k in sorted(set(here) | set(reference))}
    print(json.dumps(results, indent=2))
    if not all(results.values()):
        print("Protected scope changed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
