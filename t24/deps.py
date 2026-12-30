"""deps.py — Is an unlisted package installed by something that is listed?

requirements.txt often names only direct dependencies. Flask brings Jinja2, so
"Jinja2 is not listed" does not prove that Jinja2 is absent. This module follows
the installed packages' own metadata. If the tree cannot be checked, it says so.
"""
from __future__ import annotations

from collections import deque
from importlib import metadata

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name


def _installed(name: str) -> tuple[str, list[str]] | None:
    """Return (version, requirement strings) for an installed package, or None."""
    try:
        dist = metadata.distribution(name)
    except metadata.PackageNotFoundError:
        return None
    return dist.version, list(dist.requires or [])


def unlisted_reason(package: str, requirements_text: str) -> str | None:
    """Explain why an unlisted *package* cannot be called absent, else None."""
    wanted = canonicalize_name(package)
    lines = [ln.strip() for ln in requirements_text.splitlines()]
    queue = deque((Requirement(ln), "requirements.txt")
                  for ln in lines if ln and not ln.startswith("#"))
    seen: set[tuple[str, frozenset[str]]] = set()
    unverified: list[str] = []

    while queue:
        req, parent = queue.popleft()
        name = canonicalize_name(req.name)
        if name == wanted:
            return (f"{package} is not listed in requirements.txt but {parent} depends on it — "
                    f"pin it to check its version")
        key = (name, frozenset(req.extras))
        if key in seen:
            continue
        seen.add(key)
        info = _installed(name)
        if info is None or not req.specifier.contains(info[0], prereleases=True):
            unverified.append(name)
            continue
        for text in info[1]:
            child = Requirement(text)
            if _applies(child, req.extras):
                queue.append((child, name))

    if unverified:
        return (f"{package} is not listed in requirements.txt, but the dependencies of "
                f"{', '.join(sorted(set(unverified))[:3])} cannot be checked in this environment")
    return None


def _applies(req: Requirement, extras: set[str]) -> bool:
    """Skip only extras nobody asked for. The product may run on another platform
    or Python version, so other markers never exclude a dependency."""
    if req.marker is None or "extra" not in str(req.marker):
        return True
    return any(req.marker.evaluate({"extra": e}) for e in extras)
