"""reach_refs.py — Safety net: is an unreached target really unreachable?

The call graph follows calls. It cannot follow a function stored in a variable
or a dict, or code that a framework runs. So when no path is found, this module
looks for every place the target is mentioned. A mention is only dismissed when
the function around it is provably dead; otherwise it becomes an uncertain site
and the verdict is under_investigation.
"""
from __future__ import annotations

import ast
import pathlib
import re
from dataclasses import dataclass, field

from t24.reach_graph import Node, ParsedFile
from t24.reach_parse import rel_fwd_product

_MODULE_LEVEL = "<module>"
_HANDLER_PARAMS = frozenset({"request", "req", "event", "environ", "scope"})
# These can run or look up any code by name, so nothing can be ruled out after them.
_RUNS_ANYTHING = frozenset({"exec", "eval", "globals", "locals", "vars"})
_TEMPLATE_SUFFIXES = frozenset(
    {".html", ".htm", ".xml", ".xhtml", ".svg", ".txt", ".j2", ".jinja", ".jinja2"}
)


@dataclass
class _Scope:
    """What is needed to decide whether a function can be run by something else."""
    external: bool = False      # decorated, framework base class, or handler-like


@dataclass
class References:
    uses: list[tuple[ParsedFile, str, str, int]] = field(default_factory=list)  # pf, scope, fq, line
    dynamic: list[tuple[ParsedFile, str, str, int]] = field(default_factory=list)
    fqs: set[str] = field(default_factory=set)      # fully-qualified names mentioned
    loose: set[str] = field(default_factory=set)    # names whose owner is unknown
    scopes: dict[Node, _Scope] = field(default_factory=dict)


def collect_references(parsed_files: list[ParsedFile], modules: dict[str, ParsedFile]) -> References:
    refs = References()
    for pf in parsed_files:
        refs.fqs.update(canonical_name(fq, modules) for fq in pf.aliases.values())
        _walk_body(pf.tree.body, pf, refs, modules, cls=None)
    return refs


def canonical_name(fq: str, modules: dict[str, ParsedFile]) -> str:
    """Follow product re-exports: compat.fl → yaml.full_load."""
    for _ in range(10):     # bounded, so circular re-exports cannot hang the scan
        parts = fq.split(".")
        for i in range(len(parts) - 1, 0, -1):
            pf = modules.get(".".join(parts[:i]))
            if pf is None:
                continue
            alias = pf.aliases.get(parts[i])
            if parts[i] in pf.calls or alias is None:
                return fq
            new = ".".join([alias, *parts[i + 1:]])
            break
        else:
            return fq
        if new == fq:
            return fq
        fq = new
    return fq


def untraced_uses(
    target: str, refs: References, graph: dict, entries: list[Node], explicit: bool,
) -> list[dict]:
    """Return an uncertain site for each use of *target* that may still run."""
    visited = _closure(graph, entries)
    known_entries = explicit or any(func != _MODULE_LEVEL for _, func in entries)
    sites: dict[tuple[str, int], dict] = {}
    found = [(*use, "is used here but could not be traced from an entry point")
             for use in refs.uses if _may_be_target(use[2], target)]
    found += [(*use, "can run code that cannot be traced") for use in refs.dynamic]
    for pf, scope, name, line, why in found:
        node = (pf.rel_path, scope)
        if node not in visited and known_entries and _is_dead(pf, scope, refs):
            continue
        sites.setdefault((pf.rel_path, line), {
            "file": pf.rel_path, "line": line,
            "reason": f"{name} {why}",
        })
    return list(sites.values())


def untraced_filter_uses(
    name: str, parsed_files: list[ParsedFile], root: pathlib.Path, cwd: pathlib.Path,
) -> list[dict]:
    """Find a template filter anywhere: other templates, or strings in the code."""
    pattern = re.compile(
        r"\|\s*" + re.escape(name) + r"\b|\{%-?\s*filter\s+" + re.escape(name) + r"\b"
    )
    reason = f"template filter {name} is used here but could not be traced from a route"
    sites: list[dict] = []
    for path in sorted(root.rglob("*")):
        if path.suffix == ".py" or not path.is_file():
            continue
        if path.suffix.lower() not in _TEMPLATE_SUFFIXES and "templates" not in path.parts:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for m in pattern.finditer(text):
            sites.append({"file": rel_fwd_product(path, cwd, root),
                          "line": text.count("\n", 0, m.start()) + 1, "reason": reason})
    for pf in parsed_files:
        for node in ast.walk(pf.tree):
            if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                    and (node.value == name or pattern.search(node.value))):
                sites.append({"file": pf.rel_path, "line": node.lineno, "reason": reason})
    return sites


# ---------------------------------------------------------------------------
# Matching and dead-code rules
# ---------------------------------------------------------------------------

def _may_be_target(fq: str, target: str) -> bool:
    if fq == target or fq.startswith(target + "."):
        return True
    if target.startswith(fq + "."):     # the module itself used as a value
        return True
    a, b = fq.split("."), target.split(".")
    return a[0] == b[0] and a[-1] == b[-1]      # yaml.loader.X for yaml.X


def _is_dead(pf: ParsedFile, scope: str, refs: References) -> bool:
    """True only when nothing in the product, and no framework, can run *scope*."""
    if scope == _MODULE_LEVEL or refs.scopes[(pf.rel_path, scope)].external:
        return False
    if any(part in refs.loose for part in scope.split(".")):
        return False
    owner = ".".join(p for p in (pf.dotted_path, scope.split(".")[0]) if p)
    return not any(fq == owner or fq.startswith(owner + ".") for fq in refs.fqs)


def _closure(graph: dict, entries: list[Node]) -> set[Node]:
    seen, stack = set(entries), list(entries)
    while stack:
        for neighbor, _, _ in graph.get(stack.pop(), []):
            if neighbor not in seen:
                seen.add(neighbor)
                stack.append(neighbor)
    return seen


# ---------------------------------------------------------------------------
# Walking one file
# ---------------------------------------------------------------------------

def _walk_body(body, pf, refs, modules, cls: ast.ClassDef | None) -> None:
    module = _RefVisitor(pf, _MODULE_LEVEL, refs, modules)
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            name = f"{cls.name}.{node.name}" if cls else node.name
            params = [a.arg for a in [*node.args.posonlyargs, *node.args.args]]
            params = [p for p in params if p not in ("self", "cls")]
            external = bool(node.decorator_list) or bool(params and params[0] in _HANDLER_PARAMS)
            if cls:
                external |= bool(cls.decorator_list or cls.keywords) or any(
                    not (isinstance(b, ast.Name) and b.id == "object") for b in cls.bases)
            old = refs.scopes.get((pf.rel_path, name))
            refs.scopes[(pf.rel_path, name)] = _Scope(external or bool(old and old.external))
            for expr in [*node.decorator_list, node.args, *([node.returns] if node.returns else [])]:
                module.visit(expr)
            inner = _RefVisitor(pf, name, refs, modules)
            for stmt in node.body:
                inner.visit(stmt)
        elif isinstance(node, ast.ClassDef):
            for expr in [*node.decorator_list, *node.bases, *node.keywords]:
                module.visit(expr)
            _walk_body(node.body, pf, refs, modules, cls=node)
        else:
            module.visit(node)


class _RefVisitor(ast.NodeVisitor):
    """Record every full dotted name (a.b.c) that is read."""

    def __init__(self, pf, scope, refs, modules) -> None:
        self.pf, self.scope, self.refs, self.modules = pf, scope, refs, modules

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self._record(node.id, [], node.lineno)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        attrs, base = [node.attr], node.value
        while isinstance(base, ast.Attribute):
            attrs.insert(0, base.attr)
            base = base.value
        if isinstance(base, ast.Name):
            self._record(base.id, attrs, node.lineno)
        else:
            self.refs.loose.update(attrs)
            self.visit(base)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str) and node.value.isidentifier():
            self.refs.loose.add(node.value)     # getattr(obj, "name"), registries

    def _record(self, root: str, attrs: list[str], line: int) -> None:
        alias = self.pf.aliases.get(root)
        if alias is None:
            if root in _RUNS_ANYTHING and not attrs and root not in self.pf.calls:
                self.refs.dynamic.append((self.pf, self.scope, f"{root}()", line))
            # A local name: a function of this file, or an object of unknown type.
            self.refs.fqs.add(".".join(p for p in (self.pf.dotted_path, root, *attrs) if p))
            self.refs.loose.update(attrs)
            return
        fq = canonical_name(".".join([alias, *attrs]), self.modules)
        self.refs.fqs.add(fq)
        self.refs.uses.append((self.pf, self.scope, fq, line))
        mod, _, name = fq.rpartition(".")
        in_product = any(fq == m or fq.startswith(m + ".") for m in self.modules if m)
        if in_product and not (mod in self.modules and name in self.modules[mod].calls):
            self.refs.loose.update(attrs or [name])
