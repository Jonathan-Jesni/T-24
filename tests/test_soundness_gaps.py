"""tests/test_soundness_gaps.py

Projects that T-24 wrongly cleared. Each one uses the vulnerable symbol in a
way the engine could not follow, and it answered "not reached" with no warning.

Required answer: reached, or uncertain. Never a silent "not reached".
"""
from __future__ import annotations

import json
import pathlib
import textwrap

import pytest

from t24.reach import scan

TARGET = "yaml.full_load"
REPO_ROOT = pathlib.Path(__file__).parent.parent

FLASK = "import yaml\nfrom flask import Flask\napp = Flask(__name__)\n"


def _write(root: pathlib.Path, files: dict[str, str]) -> pathlib.Path:
    for name, src in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(src), encoding="utf-8")
    return root


def _scan(root, files, target=TARGET):
    return scan(_write(root, files), [target], [], [])[0]


# ── Must be reached, with evidence ─────────────────────────────────────────

REACHED = {
    "module_level_if": {"app.py": """
        import os, yaml
        if os.environ.get("X"):
            CFG = yaml.full_load("x")
    """},
    "module_level_else": {"app.py": """
        import yaml
        if __name__ == "__main__":
            pass
        else:
            CFG = yaml.full_load("x")
    """},
    "class_body": {"app.py": """
        import yaml
        class C:
            CFG = yaml.full_load("x")
    """},
    "default_argument": {"app.py": """
        import yaml
        def f(cfg=yaml.full_load("x")):
            return cfg
    """},
    "product_decorator": {"app.py": """
        import yaml
        def wrap(fn):
            yaml.full_load("x")
            return fn
        @wrap
        def f():
            return 1
    """},
    "app_factory": {"app.py": """
        import yaml
        from flask import Flask
        def create_app():
            app = Flask(__name__)
            @app.route("/")
            def f():
                return yaml.full_load("x")
            return app
    """},
    "renamed_reexport": {
        "compat.py": "from yaml import full_load as fl\n",
        "app.py": FLASK + "from compat import fl\n@app.route('/')\ndef f():\n    return fl('x')\n",
    },
    "package_init_reexport": {
        "svc/__init__.py": "from .helpers import parse\n",
        "svc/helpers.py": "import yaml\ndef parse(raw):\n    return yaml.full_load(raw)\n",
        "app.py": FLASK + "from svc import parse\n@app.route('/')\ndef f():\n    return parse('x')\n",
    },
}


@pytest.mark.parametrize("name", REACHED)
def test_reached_with_evidence(name, tmp_path):
    r = _scan(tmp_path, REACHED[name])
    assert r.reachable is True
    assert r.evidence and r.evidence[-1].line > 0


# ── Cannot be traced: must be uncertain, naming the place ──────────────────

UNCERTAIN = {
    "saved_in_variable": FLASK + "loader = yaml.full_load\n@app.route('/')\ndef f():\n    return loader('x')\n",
    "saved_in_dict": FLASK + "L = {'y': yaml.full_load}\n@app.route('/')\ndef f():\n    return L['y']('x')\n",
    "local_variable": FLASK + "@app.route('/')\ndef f():\n    g = yaml.full_load\n    return g('x')\n",
    "module_in_variable": FLASK + "y = yaml\n@app.route('/')\ndef f():\n    return y.full_load('x')\n",
    "submodule_path": FLASK + "import yaml.loader\n@app.route('/')\ndef f():\n    return yaml.loader.full_load('x')\n",
    "constructor": FLASK + "class S:\n    def __init__(self):\n        yaml.full_load('x')\n@app.route('/')\ndef f():\n    S()\n    return ''\n",
    "unknown_framework": "import yaml\ndef view(request):\n    return yaml.full_load(request.body)\n",
    "view_beside_flask": FLASK + "@app.route('/')\ndef f():\n    return ''\ndef view(request):\n    return yaml.full_load(request.body)\n",
    "unknown_decorator": FLASK + "@app.route('/')\ndef f():\n    return ''\n@task\ndef job():\n    return yaml.full_load('x')\n",
    "exec_string": FLASK + "@app.route('/')\ndef f():\n    exec(\"yaml.full_load('x')\")\n    return ''\n",
    "built_name": FLASK + "def do_yaml():\n    return yaml.full_load('x')\n@app.route('/')\ndef f():\n    return globals()['do_' + 'yaml']()\n",
    "property": FLASK + "class A:\n    @property\n    def v(self):\n        return yaml.full_load('x')\n@app.route('/')\ndef f():\n    return A().v\n",
    "special_method": FLASK + "class A:\n    def __enter__(self):\n        return yaml.full_load('x')\n    def __exit__(self, *a):\n        pass\n@app.route('/')\ndef f():\n    with A() as v:\n        return v\n",
    "framework_class": FLASK + "@app.route('/')\ndef f():\n    return ''\nclass V(View):\n    def get(self, r):\n        return yaml.full_load('x')\n",
}


@pytest.mark.parametrize("name", UNCERTAIN)
def test_uncertain_not_cleared(name, tmp_path):
    r = _scan(tmp_path, {"app.py": UNCERTAIN[name]})
    assert r.reachable or r.uncertain
    if r.uncertain:
        assert r.uncertain_sites[0]["file"].endswith("app.py")
        assert r.uncertain_sites[0]["line"] > 0


# ── Must still be cleared, or the tool is useless ──────────────────────────

CLEARED = {
    "unused_import": FLASK + "@app.route('/')\ndef f():\n    return yaml.safe_load('x')\n",
    "dead_function": FLASK + "@app.route('/')\ndef f():\n    return ''\ndef _old():\n    return yaml.full_load('x')\n",
    "eval_method_is_not_builtin": FLASK + "@app.route('/')\ndef f():\n    return model.eval()\n",
    "comment_only": FLASK + "# yaml.full_load is dangerous\n@app.route('/')\ndef f():\n    return ''\n",
}


@pytest.mark.parametrize("name", CLEARED)
def test_still_cleared(name, tmp_path):
    r = _scan(tmp_path, {"app.py": CLEARED[name]})
    assert (r.reachable, r.uncertain) == (False, False)


# ── Template filters ───────────────────────────────────────────────────────

RENDER = """
    from flask import Flask, render_template
    app = Flask(__name__)
    @app.route("/")
    def f():
        return render_template("a.html")
"""


def _scan_filter(root, files):
    return scan(_write(root, files), [], ["xmlattr"], [])[0]


def test_filter_outside_cwd_does_not_crash(tmp_path):
    r = _scan_filter(tmp_path, {"app.py": RENDER, "templates/a.html": "<p {{ x|xmlattr }}>"})
    assert r.reachable is True


@pytest.mark.parametrize("files", [
    {"templates/a.html": "{% include 'b.html' %}", "templates/b.html": "<p {{ x | xmlattr }}>"},
    {"templates/a.html": "{% filter xmlattr %}x{% endfilter %}"},
    {"templates/a.html": "{{ x |\n xmlattr }}"},
    {"bp/templates/c.html": "{{ x|xmlattr }}"},
    {"inline.py": "T = '<p {{ x|xmlattr }}>'\n"},
])
def test_filter_elsewhere_is_not_cleared(files, tmp_path):
    r = _scan_filter(tmp_path, {"app.py": RENDER, **files})
    assert r.reachable or r.uncertain


def test_filter_absent_is_cleared(tmp_path):
    r = _scan_filter(tmp_path, {"app.py": RENDER, "templates/a.html": "xmlattr {{ x }}"})
    assert (r.reachable, r.uncertain) == (False, False)


# ── Whole CLI, using the committed cache ───────────────────────────────────

def _run_cli(tmp_path, files, requirements, monkeypatch):
    from t24.cli import main
    monkeypatch.setattr("t24.verdict.find_internal_callers", lambda *_: [])
    product = _write(tmp_path / "p", {**files, "requirements.txt": requirements})
    out = tmp_path / "out"
    assert main(["scan", str(product), "--advisories", str(REPO_ROOT / "advisories"),
                 "--cache", str(REPO_ROOT / "cache"), "--out", str(out), "--offline"]) == 0
    dossier = json.loads((out / "dossier.json").read_text(encoding="utf-8"))
    return {f["cve"]: f for f in dossier["findings"]}


def test_cli_finds_rendered_template_filter(tmp_path, monkeypatch):
    found = _run_cli(tmp_path, {"app.py": RENDER, "templates/a.html": "<p {{ x|xmlattr }}>"},
                     "Jinja2==3.1.2\n", monkeypatch)["CVE-2024-22195"]
    assert found["status"] == "affected"
    assert found["evidence"][-1]["file"].endswith("templates/a.html")


def test_cli_indirect_dependency_is_not_cleared(tmp_path, monkeypatch):
    """Flask installs Jinja2, so an unlisted Jinja2 is still in the product."""
    monkeypatch.setattr("t24.deps.unlisted_reason",
                        lambda pkg, _t: "installed through flask" if pkg == "jinja2" else None)
    found = _run_cli(tmp_path, {"app.py": "x = 1\n"}, "Flask==2.3.0\n", monkeypatch)
    assert found["CVE-2024-22195"]["status"] == "under_investigation"
    assert "flask" in found["CVE-2024-22195"]["reason"]
    assert found["CVE-2020-14343"]["justification"] == "component_not_present"


def test_new_extraction_keeps_symbol_kind(tmp_path):
    """The kind must survive the first (uncached) run and the cached rerun."""
    from unittest import mock
    from t24.advisory import extract
    from t24.advisory_providers import LLMResult
    raw = LLMResult({"package": "jinja2", "symbols": [{"name": "xmlattr", "kind": "template_filter"}]})
    advisory = next((REPO_ROOT / "advisories").glob("CVE-2024-22195*.md"))
    with mock.patch("t24.advisory.call_provider", return_value=raw):
        first = extract(advisory, cache_dir=tmp_path)
    second = extract(advisory, cache_dir=tmp_path, offline=True)
    assert first.symbol_kinds == second.symbol_kinds == {"xmlattr": "template_filter"}
