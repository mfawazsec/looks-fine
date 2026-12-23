#!/usr/bin/env python3
# /// script
# requires-python = ">=3.9"
# dependencies = ["pyyaml>=6.0.3,<7"]
# ///
"""Find GitHub Actions pipelines that are green because the check never really ran.

Reads workflow files. Runs nothing from the scanned repository. With --gh it also
reads branch protection through `gh api` GET requests.
"""
import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import textwrap
import unicodedata
from urllib.parse import quote

try:
    import yaml
except ImportError:
    sys.stderr.write("always-green needs PyYAML. Either run it with `uv run always-green.py`\n"
                     "or install it with `python3 -m pip install pyyaml`.\n")
    sys.exit(2)

VERSION = "0.1.0"
TOOL = "always-green"
SEVERITIES = ("low", "medium", "high")
ACTIONS_APP_ID = 15368  # app_id GitHub returns for checks created by GitHub Actions
MAX_FILE = 1_000_000
MAX_EXPANDED = 3_000_000  # characters plus nodes once YAML aliases are written out
MAX_RUN = 20_000          # characters of one `run:` script


# ---------------------------------------------------------------- YAML with line numbers

class Map(dict):
    line = 0
    lines = {}


class Str(str):
    line = 0


class Expansion(ValueError):
    pass


def expanded_size(node, seen):
    """Size of the node with every alias written out. Each node is visited once."""
    size = seen.get(id(node), 0)
    if size is None:
        raise Expansion("a YAML alias refers to itself")
    if size:
        return size
    seen[id(node)] = None
    if isinstance(node, yaml.ScalarNode):
        size = 1 + len(node.value)
    else:
        children = node.value
        if isinstance(node, yaml.MappingNode):
            children = [part for pair in children for part in pair]
        size = 1 + sum(expanded_size(child, seen) for child in children)
    if size > MAX_EXPANDED:
        raise Expansion("YAML aliases expand to more than %d characters" % MAX_EXPANDED)
    seen[id(node)] = size
    return size


class Loader(yaml.SafeLoader):
    def get_single_node(self):
        # before construction, so that merge keys (`<<:`) cannot blow up either
        node = super().get_single_node()
        if node is not None:
            expanded_size(node, {})
        return node


def _map(loader, node):
    out = Map()
    out.line = node.start_mark.line + 1
    out.lines = {}
    yield out
    loader.flatten_mapping(node)
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            out[key] = loader.construct_object(value_node)
        except TypeError:
            continue  # unhashable key, not something GitHub accepts either
        out.lines[key] = key_node.start_mark.line + 1


def _str(loader, node):
    out = Str(loader.construct_scalar(node))
    # a block scalar's first content line is the one after the "|" or ">"
    out.line = node.start_mark.line + (2 if node.style in ("|", ">") else 1)
    return out


Loader.add_constructor("tag:yaml.org,2002:map", _map)
Loader.add_constructor("tag:yaml.org,2002:str", _str)


def mapping(value):
    return value if isinstance(value, dict) else {}


def seq(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def line_of(node, key):
    return getattr(node, "lines", {}).get(key, getattr(node, "line", 0))


# ---------------------------------------------------------------- `if:` expressions

UNKNOWN = object()
TOKEN = re.compile(r"\s*(?:('(?:[^']|'')*')|(-?\d+(?:\.\d+)?)|(&&|\|\||==|!=|<=|>=|[()!,<>])"
                   r"|([A-Za-z_][\w\-]*(?:(?:\.(?:[\w\-]+|\*))|\[[^\]]*\])*))")


def truthy(v):
    return v is not UNKNOWN and v not in (None, False, 0, "")


def number(v):
    if v is None or v == "":
        return 0.0
    try:
        return float(v)
    except (TypeError, ValueError):
        return float("nan")


def equal(a, b):
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()  # GitHub ignores case when comparing strings
    return number(a) == number(b)


def evaluate(expr, ctx):
    """True, False or None (cannot tell). Only simple forms are decided."""
    if expr is None:
        return True
    if isinstance(expr, bool):
        return expr
    text = str(expr).strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    if len(text) > 5000 or "${{" in text:
        return None
    tokens, pos = [], 0
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            if text[pos:].strip():
                return None
            break
        tokens.append(m.groups())
        pos = m.end()
    try:
        value, rest = _or(tokens, ctx)
    except (IndexError, ValueError, RecursionError):
        return None
    if rest or value is UNKNOWN:
        return None
    return truthy(value)


def _peek(tokens):
    return tokens[0][2] if tokens else None


def _or(tokens, ctx):
    value, tokens = _and(tokens, ctx)
    while _peek(tokens) == "||":
        right, tokens = _and(tokens[1:], ctx)
        if truthy(value) or truthy(right):
            value = True
        elif value is UNKNOWN or right is UNKNOWN:
            value = UNKNOWN
        else:
            value = False
    return value, tokens


def _and(tokens, ctx):
    value, tokens = _cmp(tokens, ctx)
    while _peek(tokens) == "&&":
        right, tokens = _cmp(tokens[1:], ctx)
        falsy = [v for v in (value, right) if v is not UNKNOWN and not truthy(v)]
        if falsy:
            value = False
        elif value is UNKNOWN or right is UNKNOWN:
            value = UNKNOWN
        else:
            value = True
    return value, tokens


def _cmp(tokens, ctx):
    value, tokens = _unary(tokens, ctx)
    op = _peek(tokens)
    if op in ("==", "!=", "<", ">", "<=", ">="):
        right, tokens = _unary(tokens[1:], ctx)
        if op in ("==", "!="):
            value = equal(value, right)
            if op == "!=" and value is not UNKNOWN:
                value = not value
        else:
            value = UNKNOWN
    return value, tokens


def _unary(tokens, ctx):
    string, num, op, name = tokens[0]
    rest = tokens[1:]
    if op == "!":
        value, rest = _unary(rest, ctx)
        return (UNKNOWN if value is UNKNOWN else not truthy(value)), rest
    if op == "(":
        value, rest = _or(rest, ctx)
        if _peek(rest) != ")":
            raise ValueError
        return value, rest[1:]
    if string is not None:
        return string[1:-1].replace("''", "'"), rest
    if num is not None:
        return float(num), rest
    if name is None:
        raise ValueError
    if _peek(rest) == "(":
        args, rest = [], rest[1:]
        while _peek(rest) != ")":
            value, rest = _or(rest, ctx)
            args.append(value)
            if _peek(rest) == ",":
                rest = rest[1:]
        return _call(name.lower(), args), rest[1:]
    if name in ("true", "false"):
        return name == "true", rest
    if name == "null":
        return None, rest
    return ctx.get(name, UNKNOWN), rest


def _call(name, args):
    if name in ("always", "success"):
        return True
    if name in ("cancelled", "failure"):
        return False  # the question is always "what happens when nothing has failed yet"
    if len(args) == 2 and UNKNOWN not in args:
        hay, needle = args
        if name == "contains" and isinstance(hay, list):
            return needle in hay
        if isinstance(hay, str) and isinstance(needle, str):
            hay, needle = hay.lower(), needle.lower()
            if name == "contains":
                return needle in hay
            if name == "startswith":
                return hay.startswith(needle)
            if name == "endswith":
                return hay.endswith(needle)
    return UNKNOWN


def has_status_function(expr):
    return bool(re.search(r"\b(always|cancelled|failure)\s*\(", str(expr or "")))


# ---------------------------------------------------------------- shell scripts

def lex(script):
    """Split a shell script into (word or operator, line offset). Quotes, $( ), comments and
    heredocs are kept from splitting. This is not a shell parser."""
    out, word, line, start, i = [], "", 0, 0, 0
    quote_char, depth, heredocs = "", 0, []
    n = len(script)

    def flush():
        nonlocal word
        if word:
            out.append((word, start))
            word = ""

    while i < n:
        c = script[i]
        if not word:
            start = line
        if c == "\\" and i + 1 < n and quote_char != "'":
            if script[i + 1] == "\n":
                line += 1
            else:
                word += script[i:i + 2]
            i += 2
            continue
        if quote_char:
            word += c
            if c == quote_char:
                quote_char = ""
            line += c == "\n"
            i += 1
            continue
        if c in "'\"`":
            quote_char = c
            word += c
        elif c == "(":
            depth += 1
            word += c
        elif c == ")" and depth:
            depth -= 1
            word += c
        elif depth:
            word += c
            line += c == "\n"
        elif c == "#" and not word:
            while i < n and script[i] != "\n":
                i += 1
            continue
        elif script.startswith("<<", i) and not script.startswith("<<<", i):
            m = re.match(r"<<-?\s*\\?['\"]?([A-Za-z_]\w*)['\"]?", script[i:])
            if m:
                heredocs.append(m.group(1))
                word += m.group(0)
                i += m.end()
                continue
            word += c
        elif c in " \t\r":
            flush()
        elif c == "\n":
            flush()
            out.append(("\n", line))
            line += 1
            while heredocs:
                end = heredocs.pop(0)
                while i + 1 < n:
                    j = script.find("\n", i + 1)
                    j = n if j < 0 else j
                    text, i = script[i + 1:j].strip(), j
                    line += 1
                    if text == end:
                        break
        elif script[i:i + 2] in ("&&", "||"):
            flush()
            out.append((script[i:i + 2], line))
            i += 2
            continue
        elif c in ";|" or (c == "&" and not word.endswith((">", "<")) and script[i + 1:i + 2] != ">"):
            flush()
            out.append((c, line))
        else:
            word += c
        i += 1
    flush()
    return out


def shell_lists(script):
    """[[{"segments": [[words]], "next": op, "line": n}, ...], ...], one inner list per and-or chain."""
    lists, chain, segments, words, braces, first = [], [], [], [], 0, None

    def end_pipeline(op):
        nonlocal segments, words, first
        if words:
            segments.append(words)
        if segments:
            chain.append({"segments": segments, "next": op, "line": first})
        segments, words, first = [], [], None

    for tok, line in lex(script):
        if tok == "{":
            braces += 1
        elif tok == "}" and braces:
            braces -= 1
        if braces and tok in (";", "\n", "&&", "||", "|", "&"):
            words.append(";" if tok == "\n" else tok)
        elif tok in ("&&", "||"):
            end_pipeline(tok)
        elif tok == "|":
            if words:
                segments.append(words)
                words = []
        elif tok in (";", "\n", "&"):
            if tok == "\n" and chain and not words and not segments:
                continue  # a line ending in && or || continues on the next one
            end_pipeline(None)
            if chain:
                lists.append(chain)
                chain = []
        else:
            if first is None:
                first = line
            words.append(tok)
    end_pipeline(None)
    if chain:
        lists.append(chain)
    return lists


WRAPPERS = re.compile(
    r"^(?:(?:\w+=(?:\$\(.*?\)|'[^']*'|\"[^\"]*\"|\S*)|then|do|else|time|sudo(?: -E)?|env|nice|npx(?: -[\w\-]+)*|"
    r"pnpm exec|yarn exec|bundle exec|xvfb-run(?: -[\w\-]+(?:=\S+)?)*|timeout \S+|[({]|"
    r"(?:uv|poetry|pipenv|hatch|pdm) run(?: --(?:with|python|extra|group)[= ]\S+| -[\w\-]+)*|"
    r"(?:python[\d.]*|\$\{?PYTHON\}?) -m|coverage run(?: -[\w\-=]+)* -m|\./node_modules/\.bin/)(?:\s+|(?<=[({/])))+")

JS = r"(?:npm|pnpm|yarn|bun)(?: run)?(?: -[\w\-]+(?:=\S+)?)*"
CHECKS = [  # (kind, tool, regex anchored at the start of one command)
    ("test", "pytest", r"(?:pytest|py\.test)\b"),
    ("test", "tox", r"(?:tox|nox)\b"),
    ("test", "unittest", r"unittest\b"),
    ("test", "go test", r"(?:go test|gotestsum)\b"),
    ("test", "npm test", JS + r" (?:test|t)(?![\w\-])"),
    ("test", "npm test", JS + r" test:[\w:\-]+"),
    ("test", "jest", r"(?:jest|vitest|mocha|ava|karma)\b"),
    ("test", "e2e", r"(?:playwright test|cypress run)\b"),
    ("test", "cargo test", r"cargo(?: \+\S+)?(?: insta)? (?:test|nextest)\b"),
    ("test", "mvn test", r"(?:\./)?mvnw? (?:-\S+ )*(?:clean )?(?:test|verify)\b"),
    ("test", "gradle test", r"(?:\./)?gradlew? (?:-\S+ )*(?:clean )?(?:test|check)\b"),
    ("test", "make test", r"(?:make|just|task) (?:-\S+ )*(?:(?:test|check|tests)(?:[\-_][\w\-]*)?|[\w\-]+-tests?)(?!\S)"),
    ("test", "other test", r"(?:rspec|phpunit|ctest|dotnet test|bazel test|rake test|deno test|swift test|wasm-pack test)\b"),
    ("test", "test script", r"(?:bash |sh )?(?:\./)?(?:[\w\-]+/)*(?:run[_\-])?tests?(?:[_\-][\w\-]*)?\.sh\b"),
    ("lint", "eslint", JS + r" lint(?![\w\-])"),
    ("lint", "eslint", r"eslint\b"),
    ("lint", "ruff", r"ruff (?:check|format .*--check)"),
    ("lint", "flake8", r"flake8\b"),
    ("lint", "pylint", r"pylint\b"),
    ("lint", "types", r"(?:mypy|pyright|tsc --noEmit)\b"),
    ("lint", "golangci-lint", r"golangci-lint run\b"),
    ("lint", "go vet", r"go vet\b"),
    ("lint", "pre-commit", r"(?:pre-commit|prek) run\b"),
    ("lint", "clippy", r"cargo(?: \+\S+)? clippy\b"),
    ("lint", "other lint", r"(?:hadolint|shellcheck|actionlint|rubocop|make lint|black .*--check|prettier .*--check)\b"),
    ("security", "semgrep", r"semgrep(?: |$)"),
    ("security", "trivy", r"trivy (?:-\S+ )*(?:image|i|fs|filesystem|repo|repository|rootfs|config|sbom|k8s|vm)\b"),
    ("security", "grype", r"grype (?!db\b|version\b)"),
    ("security", "bandit", r"bandit\b"),
    ("security", "checkov", r"checkov\b"),
    ("security", "tfsec", r"tfsec\b"),
    ("security", "zizmor", r"zizmor\b"),
    ("security", "scout", r"docker scout cves\b"),
    ("security", "audit", r"(?:npm audit|pnpm audit|yarn audit|pip-audit|cargo audit|govulncheck|osv-scanner|"
                          r"safety (?:check|scan)|snyk (?:\w+ )?test|gitleaks|trufflehog)\b"),
]
CHECKS = [(kind, tool, re.compile(rx)) for kind, tool, rx in CHECKS]

ACTIONS = {
    "aquasecurity/trivy-action": ("security", "trivy"),
    "semgrep/semgrep-action": ("security", "semgrep"),
    "returntocorp/semgrep-action": ("security", "semgrep"),
    "anchore/scan-action": ("security", "grype"),
    "github/codeql-action/analyze": ("security", "codeql"),
    "golangci/golangci-lint-action": ("lint", "golangci-lint"),
    "super-linter/super-linter": ("lint", "other lint"),
    "gitleaks/gitleaks-action": ("security", "audit"),
    "trufflesecurity/trufflehog": ("security", "audit"),
    "google/osv-scanner-action": ("security", "audit"),
    "pypa/gh-action-pip-audit": ("security", "audit"),
    "bridgecrewio/checkov-action": ("security", "checkov"),
    "docker/scout-action": ("security", "scout"),
    "cypress-io/github-action": ("test", "e2e"),
}


def command_text(words):
    return WRAPPERS.sub("", " ".join(words)).strip()


def classify(command):
    if re.search(r"(?:^| )(?:--version|--help|version)$", command):
        return None
    if re.search(r" --(?:accept|update-snapshots|snapshot-update|updateSnapshot)\b", command):
        return None  # rewrites snapshots, it is not a check
    for kind, tool, rx in CHECKS:
        if rx.match(command):
            return kind, tool
    return None


def shell_flags(shell):
    """(errexit, pipefail) for a `shell:` value, or None for a shell that is not POSIX-like."""
    if shell is None:
        return True, False  # unspecified: bash -e {0}
    text = str(shell).strip()
    if text == "bash":
        return True, True   # bash --noprofile --norc -eo pipefail {0}
    if text == "sh":
        return True, False
    head = text.split()
    if head and os.path.basename(head[0]) in ("bash", "sh", "zsh"):
        return bool(re.search(r" -\w*e", text)), "pipefail" in text
    return None


NOOP = re.compile(r"^(?:true|:|/bin/true|echo\b.*|printf\b.*|exit 0)\s*\)?$")


def swallows(script, flags):
    """[(line offset, kind, tool, command, how)] for check commands whose failure is lost."""
    errexit, pipefail = flags
    lists = shell_lists(script)
    found = []
    for index, chain in enumerate(lists):
        head = chain[0]["segments"][0]
        if head[0] == "set":
            args = " ".join(head[1:])
            for sign, letters in re.findall(r"(?:^| )([-+])([a-z]+(?: pipefail)?)", args):
                value = sign == "-"
                short = letters.split()[0]
                if "e" in short:
                    errexit = value
                if "pipefail" in letters:
                    pipefail = value
            continue
        if head[0] in ("if", "elif", "while", "until", "!"):
            continue  # the script reads the exit status itself
        for pos, pipeline in enumerate(chain):
            segments = pipeline["segments"]
            hit = None
            for s, segment in enumerate(segments):
                command = command_text(segment)
                kind = classify(command)
                if kind:
                    hit = (s, command, kind)
                    break
            if not hit:
                continue
            s, command, (kind, tool) = hit
            how = None
            for later in range(pos, len(chain) - 1):
                if chain[later]["next"] != "||":
                    continue
                rhs = " ".join(chain[later + 1]["segments"][0])
                body = rhs.strip("{} ;")
                parts = [p.strip() for p in body.split(";") if p.strip()]
                if rhs.startswith("{"):
                    if not re.search(r"\b(?:exit|return) (?!0\b)|\bfalse\b|=", body):
                        how = "`|| { ... }` that ends successfully"
                elif len(parts) == 1 and NOOP.match(parts[0]):
                    how = "`|| %s`" % parts[0][:30]
            if not how and s < len(segments) - 1 and not pipefail:
                last = command_text(segments[-1]).split(" ")[0]
                if last in ("tee", "cat", "tail", "head"):
                    how = "a pipe into `%s` without pipefail" % last
            after = " ".join(w for c in lists[index + 1:] for p in c for g in p["segments"] for w in g)
            after += " " + " ".join(w for p in chain[pos + 1:] for g in p["segments"] for w in g)
            read_later = re.search(r"\$\?|PIPESTATUS", after)
            if not how and lists[index + 1:] and not read_later:
                if not errexit:
                    rest = [c[0]["segments"][0] for c in lists[index + 1:]]
                    if any(r[0] not in ("fi", "done", "esac", "else", "elif", "}", ")", ";;") for r in rest):
                        how = "errexit being off (`set +e` or a custom shell), so a later command decides the exit code"
                elif pipeline["next"] == "&&" and all(p["next"] in ("&&", None) for p in chain[pos:]) \
                        and lists[index + 1][0]["segments"][0][0] not in ("fi", "done", "esac", "else", "elif"):
                    how = "`&&` before more commands (`bash -e` ignores a failure there)"
            if how:
                found.append((pipeline["line"], kind, tool, command, how))
    return found


# ---------------------------------------------------------------- repositories and workflows

class Workflow:
    def __init__(self, path, data):
        self.path, self.data = path, data
        on = data.get("on", data.get(True))  # YAML 1.1 reads the key `on` as boolean True
        if isinstance(on, dict):
            self.on = {str(k): mapping(v) for k, v in on.items()}
        else:
            self.on = {str(k): {} for k in seq(on)}
        self.jobs = {str(k): v for k, v in mapping(data.get("jobs")).items() if isinstance(v, dict)}


class Repo:
    def __init__(self, name, files, default=None, slug=None):
        self.name, self.files, self.slug = name, files, slug
        self.defaults = [default] if default else ["main", "master"]
        self.workflows, self.not_checked, self.findings = [], [], []
        self._actions = {}

    def skip(self, what, reason):
        entry = {"what": (self.name + "/" if self.name else "") + what, "reason": reason}
        if entry not in self.not_checked:
            self.not_checked.append(entry)

    def add(self, check, severity, path, line, what, why, fix):
        where = "%s:%s" % (path, line) if line else path
        self.findings.append({"check": check, "severity": severity,
                              "where": (self.name + "/" if self.name else "") + where,
                              "what": what, "why": why, "fix": fix})

    def load_yaml(self, path):
        try:
            data = yaml.load(self.files[path], Loader=Loader)
        except Expansion as exc:
            self.skip(path, str(exc))
            return None
        except (yaml.YAMLError, RecursionError, ValueError, TypeError) as exc:
            # the full message quotes the file, which may hold a secret: keep only the position
            mark = getattr(exc, "problem_mark", None)
            self.skip(path, "could not parse YAML" + (" at line %d" % (mark.line + 1) if mark else ""))
            return None
        if not isinstance(data, dict):
            self.skip(path, "not a YAML mapping")
            return None
        self.cap_runs(path, data)
        return data

    def cap_runs(self, path, data):
        for job in list(mapping(data.get("jobs")).values()) + [data.get("runs")]:
            for step in seq(mapping(job).get("steps")):
                run = mapping(step).get("run")
                if isinstance(run, str) and len(run) > MAX_RUN:
                    end = run.rfind("\n", 0, MAX_RUN)
                    short = Str(run[:end if end > 0 else MAX_RUN])
                    short.line = getattr(run, "line", 0)
                    step["run"] = short
                    self.skip("%s line %s" % (path, short.line),
                              "run script is longer than %d characters, the rest was not checked" % MAX_RUN)

    def parse(self):
        for path in sorted(self.files):
            if path.startswith(".github/workflows/"):
                data = self.load_yaml(path)
                if data is not None:
                    self.workflows.append(Workflow(path, data))

    def local_action(self, uses):
        """Steps of a composite action inside the repository, with its file path."""
        base = os.path.normpath(uses[2:] if uses.startswith("./") else uses)
        for name in ("action.yml", "action.yaml"):
            path = name if base == "." else base + "/" + name
            if path in self.files:
                if path not in self._actions:
                    data = self.load_yaml(path) or {}
                    runs = mapping(data.get("runs"))
                    steps = seq(runs.get("steps")) if runs.get("using") == "composite" else []
                    self._actions[path] = [s for s in steps if isinstance(s, dict)]
                return path, self._actions[path]
        self.skip(uses, "local action has no readable action.yml")
        return None, []


def read_repo(root, name):
    """Read the workflow files, local actions and default branch of one checkout."""
    files, problems = {}, []
    real_root = os.path.realpath(root)

    def read(rel):
        full = os.path.join(root, rel)
        if not os.path.realpath(full).startswith(real_root + os.sep):
            problems.append((rel, "symlink points outside the repository"))
            return
        try:
            if not os.path.isfile(full):
                return
            if os.path.getsize(full) > MAX_FILE:
                problems.append((rel, "file is larger than 1 MB"))
                return
            with open(full, encoding="utf-8") as handle:
                files[rel] = handle.read()
        except (OSError, UnicodeDecodeError) as exc:
            problems.append((rel, "could not read: %s" % exc.__class__.__name__))

    try:
        for entry in sorted(os.listdir(os.path.join(root, ".github", "workflows"))):
            if entry.endswith((".yml", ".yaml")):
                read(".github/workflows/" + entry)
    except OSError as exc:
        problems.append((".github/workflows", "could not list: %s" % exc.__class__.__name__))

    for text in list(files.values()):
        for ref in re.findall(r"uses:\s*['\"]?(\./[^\s'\"#@]*)", text):
            base = os.path.normpath(ref[2:] or ".")
            if not base.startswith(".."):
                for action in ("action.yml", "action.yaml"):
                    read(os.path.normpath(os.path.join(base, action)))
    for config in ("trivy.yaml", ".grype.yaml"):
        if os.path.isfile(os.path.join(root, config)):
            files[config] = ""  # only its presence matters

    default = slug = None
    try:
        with open(os.path.join(root, ".git", "refs", "remotes", "origin", "HEAD"), encoding="utf-8") as handle:
            m = re.match(r"ref: refs/remotes/origin/(\S+)", handle.read(500))
            default = m.group(1) if m else None
    except (OSError, UnicodeDecodeError):
        pass
    try:
        with open(os.path.join(root, ".git", "config"), encoding="utf-8") as handle:
            m = re.search(r'\[remote "origin"\][^\[]*?url = \S*github\.com[:/]([\w.\-]+/[\w.\-]+)', handle.read(100_000))
            slug = re.sub(r"\.git$", "", m.group(1)) if m else None
    except (OSError, UnicodeDecodeError):
        pass
    repo = Repo(name, files, default, slug)
    for rel, reason in problems:
        repo.skip(rel, reason)
    return repo


# ---------------------------------------------------------------- what a job is

NAME_SIGNAL = [
    ("test", re.compile(r"\b(tests?|unit|e2e|integration|testing)\b")),
    ("lint", re.compile(r"\b(lint|linting|typecheck|type check)\b")),
    ("security", re.compile(r"\b(security|sast|codeql|semgrep|trivy|vulnerability)\b")),
]
NAME_EXCLUDE = re.compile(r"\b(report|comment|upload|publish|notify|label|summary|deploy|release|setup|changes|"
                          r"detect|filter|matrix|build|results?|status|gate|required|cleanup)\b")


def job_name(job_id, job):
    return str(job.get("name") or job_id)


def analyse_job(repo, workflow, job_id, job):
    """What the job checks: {tool: (kind, signal)}. Also its steps, local actions expanded."""
    tools, steps = {}, []
    for step in seq(job.get("steps")):
        if not isinstance(step, dict):
            continue
        uses = str(step.get("uses") or "")
        steps.append((workflow.path, step, False, [step]))
        if uses.startswith("./"):
            path, inner = repo.local_action(uses)
            steps.extend((path, s, True, [step, s]) for s in inner)
    for _, step, _, _ in steps:
        uses = str(step.get("uses") or "").split("@")[0].lower()
        if uses in ACTIONS:
            kind, tool = ACTIONS[uses]
            tools.setdefault(tool, (kind, "action `%s`" % uses))
        for chain in shell_lists(str(step.get("run") or "")):
            for pipeline in chain:
                for segment in pipeline["segments"]:
                    command = command_text(segment)
                    hit = classify(command)
                    if hit:
                        tools.setdefault(hit[1], (hit[0], "command `%s`" % command[:40]))
    if not tools:
        words = re.sub(r"[_\-/.]+", " ", "%s %s %s" % (job_id, job.get("name") or "",
                                                       os.path.basename(str(job.get("uses") or "").split("@")[0])))
        words = words.lower()
        if not NAME_EXCLUDE.search(words):
            for kind, rx in NAME_SIGNAL:
                if rx.search(words):
                    # a name is a weak signal, so the job's own identity is the "tool"
                    tools["%s job %s" % (kind, job_id)] = (kind, "the job name")
                    break
    return tools, steps


# ---------------------------------------------------------------- events

def branch_matches(patterns, branch):
    matched = False
    for pattern in map(str, patterns):
        negate = pattern.startswith("!")
        pattern = pattern.lstrip("!")
        rx = fnmatch.translate(pattern).replace(".*.*", "\0").replace(".*", "[^/]*").replace("\0", ".*")
        if re.match(rx, branch):
            matched = not negate
    return matched


def push_covers(config, branch):
    if "branches" in config:
        return branch_matches(seq(config["branches"]), branch)
    if "branches-ignore" in config:
        return not branch_matches(seq(config["branches-ignore"]), branch)
    return not ("tags" in config or "tags-ignore" in config)


def effective_triggers(repo, workflow, depth=0):
    """A reusable workflow runs when its callers do."""
    triggers = {k: v for k, v in workflow.on.items() if k != "workflow_call"}
    if "workflow_call" in workflow.on and depth < 4:
        for caller in repo.workflows:
            if any(os.path.basename(str(j.get("uses") or "")) == os.path.basename(workflow.path)
                   and str(j.get("uses")).startswith("./") for j in caller.jobs.values()):
                for event, config in effective_triggers(repo, caller, depth + 1).items():
                    triggers.setdefault(event, config)
    return triggers


def context(repo, event, branch, draft=False):
    ctx = {"github.event_name": event, "github.ref_type": "branch", "github.event.repository.fork": False,
           "github.event.repository.default_branch": repo.defaults[0]}
    if repo.slug:
        ctx["github.repository"] = repo.slug
        ctx["github.repository_owner"] = repo.slug.split("/")[0]
    if event.startswith("pull_request"):
        ctx.update({"github.ref": "refs/pull/1/merge", "github.base_ref": branch,
                    "github.event.pull_request.base.ref": branch, "github.event.pull_request.draft": draft,
                    "github.event.pull_request.labels.*.name": []})
    else:
        ctx.update({"github.ref": "refs/heads/" + branch, "github.ref_name": branch, "github.base_ref": "",
                    "github.head_ref": "", "github.event.pull_request": None,
                    "github.event.pull_request.draft": None, "github.event.pull_request.labels.*.name": []})
    return ctx


def job_runs(workflow, job_id, ctx, seen=()):
    """True, False or None: does this job run in this context when nothing fails?"""
    job = workflow.jobs.get(job_id)
    if job is None or job_id in seen:
        return None
    own = evaluate(job.get("if"), ctx)
    if own is False or has_status_function(job.get("if")):
        return own
    for need in seq(job.get("needs")):
        upstream = job_runs(workflow, str(need), ctx, seen + (job_id,))
        if upstream is False:
            return False  # a skipped dependency skips this job too
        if upstream is None:
            own = None
    return own


def default_runs(repo, workflow, job_id):
    """Whether the job can run on the default branch: (True/False/None, list of trigger events)."""
    triggers = effective_triggers(repo, workflow)
    results, events = [], []
    for branch in repo.defaults:
        for event in ("push", "schedule", "merge_group"):
            if event in triggers and (event != "push" or push_covers(triggers[event], branch)):
                events.append(event)
                results.append(job_runs(workflow, job_id, context(repo, event, branch)))
    if not events:
        return False, events
    if True in results:
        return True, events
    return (None if None in results else False), events


def pr_events(triggers):
    return [e for e in ("pull_request", "pull_request_target") if e in triggers]


def pr_runs(repo, workflow, job_id, draft=False):
    events = pr_events(effective_triggers(repo, workflow))
    if not events:
        return False
    results = [job_runs(workflow, job_id, context(repo, events[0], b, draft)) for b in repo.defaults]
    return True if True in results else None if None in results else False


# ---------------------------------------------------------------- checks

def check_not_running(repo, jobs):
    """Checks 1 to 3: jobs switched off on the default branch, skipped on pull requests, or never
    run on drafts."""
    on_default, on_pr = set(), set()
    for (workflow, job_id), (tools, _) in jobs.items():
        if default_runs(repo, workflow, job_id)[0] is True:
            on_default.update(tools)
        if pr_runs(repo, workflow, job_id) is True:
            on_pr.update(tools)

    pr_only = {}
    for (workflow, job_id), (tools, _) in jobs.items():
        if not tools:
            continue
        job = workflow.jobs[job_id]
        expr = job.get("if")
        line = line_of(job, "if") if expr is not None else line_of(mapping(workflow.data.get("jobs")), job_id)
        label = "`%s` (%s, recognised by %s)" % (job_name(job_id, job), *next(iter(tools.values())))
        triggers = effective_triggers(repo, workflow)
        shown = " ".join(str(expr).split())[:120]

        if expr is not None and evaluate(expr, {}) is False:
            repo.add("off-on-default-branch", "high", workflow.path, line,
                     "Job %s is switched off: `if: %s` is never true." % (label, shown),
                     "It never runs, and GitHub reports a job skipped by `if:` as Success.",
                     "Remove the condition, or delete the job so nobody believes it runs.")
            continue

        runs, events = default_runs(repo, workflow, job_id)
        uncovered = not set(tools) <= on_default
        if runs is False and uncovered:
            # `event_name == 'pull_request'` with no ref test is "pull requests only" written as an if
            by_event = re.search(r"event_name\s*==\s*'pull_request", shown) \
                and not re.search(r"github\.(ref|ref_name|base_ref|event\.ref)\b", shown)
            if expr is not None and events and not by_event and pr_runs(repo, workflow, job_id) is not True:
                repo.add("off-on-default-branch", "high", workflow.path, line,
                         "Job %s is skipped on every event that runs on the default branch: `if: %s`." % (label, shown),
                         "The default branch cannot go red for this check, and the skip reports Success.",
                         "Let the condition be true for a push to the default branch.")
            elif pr_events(triggers):
                pr_only.setdefault(workflow, []).append((label, line))
        elif runs is None and uncovered:
            repo.skip("%s job %s" % (workflow.path, job_id),
                      "cannot tell whether it runs on the default branch: if: %s" % shown)

        if not pr_events(triggers) or expr is None:
            continue
        ready = pr_runs(repo, workflow, job_id, draft=False)
        drafted = pr_runs(repo, workflow, job_id, draft=True)
        if drafted is False and ready is not False:
            check_draft(repo, workflow, job_id, job, label, line, triggers)
        elif ready is False and not set(tools) <= on_pr:
            later = runs is True
            repo.add("skipped-passes", "low" if later else "medium", workflow.path, line,
                     "Job %s is skipped on an ordinary pull request: `if: %s`." % (label, shown),
                     "A job skipped by a job-level `if:` reports Success, even as a required check."
                     + (" It runs only after the merge." if later else ""),
                     "Run it on pull requests, or do not treat its green tick as a result.")

    for workflow, items in pr_only.items():
        repo.add("off-on-default-branch", "low", workflow.path, items[0][1],
                 "Never runs on the default branch (pull requests only): %s." % ", ".join(i[0] for i in items),
                 "Merged combinations, direct pushes and new advisories are never tested on the branch "
                 "you ship, so it cannot go red. Fine if every change arrives by an up-to-date pull request.",
                 "Add `push: {branches: [%s]}`, a `schedule`, or `merge_group` to `on:`." % repo.defaults[0])


def check_draft(repo, workflow, job_id, job, label, line, triggers):
    events = pr_events(triggers)
    if all("ready_for_review" in seq(triggers[e].get("types")) for e in events):
        return
    push = triggers.get("push")
    if push is not None and not set(push) & {"branches", "branches-ignore", "tags", "paths", "paths-ignore"} \
            and job_runs(workflow, job_id, context(repo, "push", "some-branch")) is True:
        return  # the same commit is checked by the push event
    repo.add("draft-never-checked", "medium", workflow.path, line,
             "Job %s skips draft pull requests, but `types:` has no `ready_for_review`." % label,
             "Marking a draft ready with no new push starts no run, so the skipped run's Success stands. "
             "Note: if an organization or enterprise ruleset requires this workflow, GitHub ignores "
             "`types:` there; that cannot be seen from the file.",
             "types: [opened, synchronize, reopened, ready_for_review]")


FLAG_WHY = "The scanner finds problems, prints them and exits 0, so the step is green."


def scanner_flag(repo, command, step, env, sarif):
    """(problem, fix, severity) when a scanner is called in a way that cannot fail."""
    uses = str(step.get("uses") or "").split("@")[0].lower()
    with_ = {str(k): str(v).lower() if isinstance(v, bool) else str(v) for k, v in mapping(step.get("with")).items()}
    level = "low" if sarif else "high"
    if uses == "aquasecurity/trivy-action":
        if with_.get("format") in ("cyclonedx", "spdx", "spdx-json", "github"):
            return None
        if "trivy-config" in with_:
            repo.skip("trivy-action with trivy-config", "the exit code may be set in that config file")
            return None
        code = with_.get("exit-code", env.get("TRIVY_EXIT_CODE"))
        if code in (None, "", "0"):
            return "trivy-action has %s" % ("no `exit-code`" if code is None else "`exit-code: 0`"), \
                   "with: {exit-code: '1'}", level
    elif uses == "anchore/scan-action" and with_.get("fail-build") == "false":
        return "anchore/scan-action has `fail-build: false`", "Remove `fail-build: false`.", level
    elif uses == "bridgecrewio/checkov-action" and with_.get("soft_fail") == "true":
        return "checkov-action has `soft_fail: true`", "Remove `soft_fail: true`.", level
    elif uses == "docker/scout-action" and "cves" in with_.get("command", "") and with_.get("exit-code") != "true":
        return "docker/scout-action has no `exit-code: true`", "with: {exit-code: true}", level
    if not command:
        return None
    words = command.split()
    has = lambda *flags: any(w == f or w.startswith(f + "=") for w in words for f in flags)
    if words[0] == "trivy":
        if re.search(r"--format[= ](cyclonedx|spdx|github)|--download-db-only", command):
            return None
        if "trivy.yaml" in repo.files or has("--config", "-c"):
            repo.skip("`%s`" % command[:60], "the exit code may be set in a trivy config file")
            return None
        m = re.search(r"--exit-code[= ]+['\"]?([^\s'\"]+)", command)
        code = m.group(1) if m else env.get("TRIVY_EXIT_CODE")
        if code in (None, "0"):
            return "`trivy` has %s" % ("no `--exit-code`" if code is None else "`--exit-code 0`"), \
                   "Add --exit-code 1", level
    elif words[0] == "semgrep":
        scanning = len(words) > 1 and words[1] != "ci" and (words[1] == "scan" or words[1].startswith("-"))
        if scanning and not has("--error", "--test", "--validate"):
            return "`semgrep scan` has no `--error`", "Add --error, or use `semgrep ci`.", level
    elif words[0] == "grype":
        if "GRYPE_FAIL_ON_SEVERITY" not in env and not has("--fail-on", "-f"):
            if ".grype.yaml" in repo.files or has("--config", "-c"):
                repo.skip("`%s`" % command[:60], "fail-on-severity may be set in a grype config file")
                return None
            return "`grype` has no `--fail-on`", "Add --fail-on high", level
    elif words[0] == "zizmor" and re.search(r"--format[= ]sarif", command):
        return "`zizmor --format sarif` exits 0 even with findings", "Use a plain run as the gate.", level
    elif command.startswith("docker scout cves") and not has("--exit-code", "-e"):
        return "`docker scout cves` has no `--exit-code`", "Add --exit-code", level
    elif words[0] in ("ruff", "flake8", "pylint", "bandit") and has("--exit-zero"):
        return "`%s --exit-zero` always exits 0" % words[0], "Remove --exit-zero", level
    elif words[0] in ("checkov", "tfsec") and has("--soft-fail"):
        return "`%s --soft-fail` always exits 0" % words[0], "Remove --soft-fail", level
    elif words[0] == "golangci-lint" and re.search(r"--issues-exit-code[= ]0\b", command):
        return "`golangci-lint --issues-exit-code=0` always exits 0", "Remove the flag.", level
    return None


def env_of(*nodes):
    env = {}
    for node in nodes:
        env.update({str(k): str(v) for k, v in mapping(node.get("env")).items()})
    return env


def default_shell(node):
    return mapping(mapping(node.get("defaults")).get("run")).get("shell")


EXPERIMENTAL = re.compile(r"(?i)(^|[\W_])(tip|nightly|experimental|canary|beta|next|preview|unstable)($|[\W_])")


def check_swallowed(repo, jobs):
    """Check 4: failures that are swallowed."""
    for (workflow, job_id), (tools, steps) in jobs.items():
        job = workflow.jobs[job_id]
        name = job_name(job_id, job)
        soft = job.get("continue-on-error")
        if soft is True and tools:
            trial = EXPERIMENTAL.search("%s %s" % (job_id, name))
            repo.add("swallowed-failure", "low" if trial else "high", workflow.path, line_of(job, "continue-on-error"),
                     "Job `%s` has `continue-on-error: true`." % name,
                     "A failing check does not fail the workflow run."
                     + (" The name suggests an experimental leg, so this may be meant." if trial else ""),
                     "Remove it, or limit it to an experimental matrix leg.")
        elif tools and isinstance(soft, str) and "matrix" not in soft:
            repo.skip("%s job %s" % (workflow.path, job_id), "continue-on-error is an expression: %s" % soft[:80])
        sarif = any("upload-sarif" in str(s.get("uses") or "") for _, s, _, _ in steps)
        every = json.dumps(job, default=str)
        flagged = []
        for path, step, composite, chain in steps:
            uses = str(step.get("uses") or "").split("@")[0].lower()
            run = step.get("run")
            env = env_of(workflow.data, job, *chain)
            commands = []
            for c in shell_lists(str(run or "")):
                for p in c:
                    for segment in p["segments"]:
                        text = command_text(segment)
                        hit = classify(text)
                        if hit:
                            commands.append((p["line"], hit, text))
            is_check = uses in ACTIONS or bool(commands)
            what_step = "Step `%s` in job `%s`" % (str(step.get("name") or uses or "run")[:50], name)

            if is_check and step.get("continue-on-error") is True:
                step_id = step.get("id")
                if step_id and re.search(r"steps\.%s\.(outcome|conclusion)" % re.escape(str(step_id)), every):
                    pass  # a later step looks at the result
                else:
                    repo.add("swallowed-failure", "low" if sarif else "high", path, line_of(step, "continue-on-error"),
                             "%s has `continue-on-error: true`." % what_step,
                             "The check can fail and the job still passes.",
                             "Remove it, or give the step an `id` and fail later on `steps.<id>.outcome`.")
                continue
            elif is_check and isinstance(step.get("continue-on-error"), str) \
                    and "matrix" not in step["continue-on-error"]:
                repo.skip("%s line %s" % (path, line_of(step, "continue-on-error")),
                          "continue-on-error is an expression: %s" % step["continue-on-error"][:80])

            if uses in ACTIONS:
                flagged.append((path, line_of(step, "uses"), ACTIONS[uses][1], what_step,
                                scanner_flag(repo, None, step, env, sarif)))
            for offset, (kind, tool), text in commands:
                if kind != "test":
                    flagged.append((path, run.line + offset if isinstance(run, Str) else line_of(step, "run"), tool,
                                    what_step, scanner_flag(repo, text, {}, env, sarif)))

            if run is None:
                continue
            shell = step.get("shell") or default_shell(job) or default_shell(workflow.data)
            windows = "windows" in str(job.get("runs-on")).lower() and "${{" not in str(job.get("runs-on"))
            if shell is None and windows and not composite:
                continue  # pwsh
            flags = shell_flags(shell)
            if flags is None:
                if commands:
                    repo.skip("%s line %s" % (path, line_of(step, "run")), "shell is not bash or sh: %s" % shell)
                continue
            for offset, kind, tool, command, how in swallows(str(run), flags):
                line = run.line + offset if isinstance(run, Str) else line_of(step, "run")
                repo.add("swallowed-failure", "medium" if kind == "lint" else "high", path, line,
                         "%s: the result of `%s` is lost through %s." % (what_step, command[:60], how),
                         "The command can fail and the step still passes."
                         + ("" if flags[1] else " Without `shell: bash`, GitHub runs `bash -e` with no pipefail."),
                         "Remove the fallback, or write `shell: bash` (adds pipefail), and let the exit code through.")

        # one scanner call in the job that does fail is enough of a gate
        strict = {tool for _, _, tool, _, problem in flagged if problem is None}
        for path, line, tool, what_step, problem in flagged:
            if problem and tool not in strict:
                repo.add("swallowed-failure", problem[2], path, line, "%s: %s." % (what_step, problem[0]),
                         FLAG_WHY + (" The job uploads SARIF, so this may be a deliberate report; then the "
                                     "gate has to be a code scanning merge protection rule." if problem[2] == "low" else ""),
                         problem[1])


GATE_NAME = re.compile(r"\b(all (green|checks?|tests?|jobs?|pass(ed)?|required)|alls green|gate|merge gate|"
                       r"(ci|checks?|tests?|build|pr) (success(ful)?|pass(ed)?|status|ok|complete[d]?|done|gate|result)|"
                       r"required( checks?| status( checks?)?)?|final (check|status|result)|status check)\b|"
                       r"^(success|ci|check)$")


def needs_closure(workflow, job_id):
    out, todo = set(), [job_id]
    while todo:
        for need in seq(workflow.jobs.get(todo.pop(), {}).get("needs")):
            if str(need) not in out:
                out.add(str(need))
                todo.append(str(need))
    return out


def check_gates(repo, jobs):
    """Check 5: a final gate job that passes when what it needs fails."""
    for (workflow, job_id), (tools, _) in jobs.items():
        job = workflow.jobs[job_id]
        needs = [str(n) for n in seq(job.get("needs"))]
        if not needs or tools or job.get("uses"):
            continue
        body = json.dumps(job, default=str)
        alls_green = "re-actors/alls-green" in body
        names = [re.sub(r"[_\-]+", " ", n.lower()).strip() for n in (job_id, str(job.get("name") or job_id))]
        if not (alls_green or (len(needs) > 1 and any(GATE_NAME.search(n) for n in names))):
            continue
        if DEPLOY_NAME.search(" ".join(names)):
            continue
        expr = job.get("if")
        line = line_of(mapping(workflow.data.get("jobs")), job_id)
        name = job_name(job_id, job)
        if not has_status_function(expr):
            repo.add("gate-passes-on-failure", "high", workflow.path, line,
                     "Gate job `%s` needs %d jobs but has no `if: always()`." % (name, len(needs)),
                     "When a needed job fails the gate is skipped, and a skipped job reports Success to a "
                     "required check.",
                     "Add `if: always()` and fail unless every `needs.*.result` is success (or skipped on purpose).")
            continue
        reads = re.search(r"needs(\.[\w\-*]+\.result|\[[^\[\]]+\]\.result)|toJSON\(\s*needs\s*\)", body, re.I)
        only_on_failure = re.search(r"\b(failure|cancelled)\s*\(", str(expr))
        if not reads and not only_on_failure:
            repo.add("gate-passes-on-failure", "high", workflow.path, line,
                     "Gate job `%s` runs `always()` but never reads the result of what it needs." % name,
                     "It is green whether the needed jobs passed or failed.",
                     "Fail when `contains(needs.*.result, 'failure') || contains(needs.*.result, 'cancelled')`.")


DEPLOY_NAME = re.compile(r"\b(deploy(ment)?|publish|release)\b")
DEPLOY_NAME_EXCLUDE = re.compile(r"\b(reports?|notes?|draft|check|verify|test|lint|dry|build|prepare|label|comment|changelog)\b")
DEPLOY_COMMAND = re.compile(
    r"(kubectl (apply|rollout|set image)|helm (upgrade|install)|terraform apply|(npm|pnpm|yarn|cargo|poetry|uv) publish|"
    r"twine upload|docker push|gh release create|aws (s3 sync|ecs update-service|lambda update-function-code|"
    r"cloudformation deploy)|gcloud (run|app|functions) deploy|firebase deploy|(flyctl|fly|serverless|sls) deploy|"
    r"vercel .*--prod|netlify deploy .*--prod|goreleaser release|mvn deploy)\b(?!.*--dry-run)")
DEPLOY_ACTIONS = ("pypa/gh-action-pypi-publish", "softprops/action-gh-release", "actions/deploy-pages",
                  "peaceiris/actions-gh-pages", "jamesives/github-pages-deploy-action",
                  "aws-actions/amazon-ecs-deploy-task-definition", "google-github-actions/deploy-cloudrun")


def is_deploy(job_id, job, steps):
    for _, step, _, _ in steps:
        uses = str(step.get("uses") or "").split("@")[0].lower()
        if uses in DEPLOY_ACTIONS:
            return "action `%s`" % uses
        if uses == "docker/build-push-action" and mapping(step.get("with")).get("push") is True:
            return "docker/build-push-action with `push: true`"
        for chain in shell_lists(str(step.get("run") or "")):
            for pipeline in chain:
                for segment in pipeline["segments"]:
                    if DEPLOY_COMMAND.match(command_text(segment)):
                        return "command `%s`" % command_text(segment)[:40]
    words = re.sub(r"[_\-]+", " ", "%s %s" % (job_id, job.get("name") or "")).lower()
    if DEPLOY_NAME.search(words) and not DEPLOY_NAME_EXCLUDE.search(words):
        return "the job name"
    return None


def check_deploys(repo, jobs):
    """Check 6: a deploy job that does not wait for the tests in its own workflow."""
    for (workflow, job_id), (tools, steps) in jobs.items():
        job = workflow.jobs[job_id]
        if any(kind == "test" for kind, _ in tools.values()):
            continue
        signal = is_deploy(job_id, job, steps)
        if not signal:
            continue
        tests = [j for (w, j), (t, _) in jobs.items()
                 if w is workflow and j != job_id and any(k == "test" for k, _ in t.values())]
        # a test job that itself waits for this deploy is a smoke test
        tests = [t for t in tests if job_id not in needs_closure(workflow, t)]
        if not tests:
            continue
        needed = needs_closure(workflow, job_id)
        expr = str(job.get("if") or "")
        line = line_of(mapping(workflow.data.get("jobs")), job_id)
        name = job_name(job_id, job)
        listed = ", ".join("`%s`" % t for t in tests[:4])
        if not needed & set(tests):
            repo.add("deploy-without-test", "high", workflow.path, line,
                     "Deploy job `%s` (recognised by %s) does not need any test job (%s)." % (name, signal, listed),
                     "The jobs run side by side, so it ships even when the tests fail.",
                     "needs: [%s]" % ", ".join(tests[:4]))
        elif has_status_function(expr) and re.search(r"always\s*\(|!\s*cancelled\s*\(", expr) \
                and not re.search(r"needs(\.[\w\-*]+\.result|\[)", expr):
            repo.add("deploy-without-test", "high", workflow.path, line_of(job, "if"),
                     "Deploy job `%s` needs tests but its `if:` runs it without reading their result." % name,
                     "`always()` or `!cancelled()` removes the default `success()`, so it ships after a failure.",
                     "Add `&& needs.<test job>.result == 'success'` to the condition.")


# ---------------------------------------------------------------- GitHub (read only)

GH_PATH = re.compile(r"^repos/[\w.\-]+/[\w.\-]+(?:/branches/[\w.\-%]+|/rules/branches/[\w.\-%]+\?per_page=100&page=\d+)?$")


class Refused(Exception):
    pass


class GhError(Exception):
    pass


def run_gh(args, runner=subprocess.run):
    """The only place an external command is started. Only `gh api --method GET <path>` passes;
    -f, -F and --input would turn the request into a POST and are refused with everything else."""
    args = list(args)
    if len(args) != 5 or args[:4] != ["gh", "api", "--method", "GET"] or not GH_PATH.match(args[4]) \
            or ".." in args[4]:
        raise Refused("refused: not on the read allowlist: %s" % " ".join(args))
    try:
        done = runner(args, capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        raise GhError("the gh CLI is not installed")
    except subprocess.TimeoutExpired:
        raise GhError("gh timed out after 30 seconds")
    if done.returncode != 0:
        raise GhError(" ".join((done.stderr or done.stdout or "gh failed").split())[:200])
    try:
        return json.loads(done.stdout)
    except ValueError:
        raise GhError("gh returned something that is not JSON")


def gh_get(path, runner):
    return run_gh(["gh", "api", "--method", "GET", path], runner)


def fetch_required(repo, slug, runner):
    """(default branch, {context: app id or None}, complete?)"""
    info = gh_get("repos/%s" % slug, runner)
    branch = info["default_branch"]
    encoded = quote(branch, safe="")
    required, complete = {}, True
    try:
        data = gh_get("repos/%s/branches/%s" % (slug, encoded), runner)
        protection = mapping(data.get("protection"))
        if data.get("protected") and "required_status_checks" not in protection and not protection:
            repo.skip("branch protection of %s" % branch, "GitHub did not return the protection settings")
            complete = False
        status = mapping(protection.get("required_status_checks"))
        for context_name in status.get("contexts") or []:
            required[context_name] = None
        for item in status.get("checks") or []:
            required[item["context"]] = item.get("app_id")
    except GhError as exc:
        repo.skip("branch protection of %s" % branch, str(exc))
        complete = False
    try:
        for page in range(1, 11):
            rules = gh_get("repos/%s/rules/branches/%s?per_page=100&page=%d" % (slug, encoded, page), runner)
            for rule in rules:
                params = mapping(rule.get("parameters"))
                if rule.get("type") == "required_status_checks":
                    for item in params.get("required_status_checks") or []:
                        required[item["context"]] = item.get("integration_id") or required.get(item["context"])
                elif rule.get("type") == "workflows":
                    names = ", ".join(str(w.get("path")) for w in params.get("workflows") or [])
                    repo.skip("ruleset required workflows (%s)" % names,
                              "they live in another file or repository; `types:` and path filters are ignored there")
                    complete = False
            if len(rules) < 100:
                break
        else:
            repo.skip("rulesets of %s" % branch, "stopped after 1000 rules")
            complete = False
    except GhError as exc:
        repo.skip("rulesets of %s" % branch, str(exc))
        complete = False
    return branch, required, complete


def check_names(repo, workflow, job_id, depth=0):
    """Regexes for the check names a job can produce."""
    job = workflow.jobs[job_id]
    name = job_name(job_id, job)[:300]
    parts = re.split(r"\$\{\{.*?\}\}", name)
    if len(parts) > 4:  # many wildcards in one regex backtrack without end
        parts = [parts[0], parts[-1]]
    pattern = ".+".join(re.escape(part) for part in parts)
    if "matrix" in mapping(job.get("strategy")) and "${{" not in name:
        pattern += r"(?: \(.*\))?"
    uses = str(job.get("uses") or "")
    if not uses:
        return [pattern]
    if uses.startswith("./") and depth < 3:
        for called in repo.workflows:
            if called.path == os.path.normpath(uses):
                return [pattern + " / " + inner for j in called.jobs
                        for inner in check_names(repo, called, j, depth + 1)]
    return [pattern + " / .+"]


def check_required(repo, jobs, slug, runner):
    """Check 7: required status checks against the jobs that exist."""
    try:
        branch, required, complete = fetch_required(repo, slug, runner)
    except (GhError, KeyError, TypeError) as exc:
        repo.skip("GitHub settings of %s" % slug, str(exc) or "unexpected response shape")
        return False
    repo.defaults = [branch]
    names = {}  # (workflow, job) -> patterns, for jobs that can report on a pull request
    for workflow, job_id in jobs:
        triggers = effective_triggers(repo, workflow)
        if pr_events(triggers) or "push" in triggers or "merge_group" in triggers:
            if "workflow_call" not in workflow.on or len(workflow.on) > 1:
                names[(workflow, job_id)] = check_names(repo, workflow, job_id)

    matched = set()
    for context_name, app in sorted(required.items()):
        exact, vague = [], False
        for key, patterns in names.items():
            for pattern in patterns:
                if re.fullmatch(pattern, context_name):
                    if pattern.replace(".+", "").replace(r"(?: \(.*\))?", "").strip("\\ /"):
                        exact.append(key)
                    else:
                        vague = True
        if not exact:
            if app not in (None, -1, ACTIONS_APP_ID):
                repo.skip("required check `%s`" % context_name, "reported by another GitHub App (id %s)" % app)
            elif vague:
                repo.skip("required check `%s`" % context_name, "a job name is computed, so it cannot be matched")
            else:
                repo.add("required-check-missing", "high" if app == ACTIONS_APP_ID else "low",
                         "%s@%s" % (slug, branch), 0,
                         "Required check `%s` is not produced by any job in this repository." % context_name,
                         "It waits as Expected, or something other than these workflows is reporting it.",
                         "Rename the required check to a job name that exists, or remove it.")
        for workflow, job_id in exact:
            matched.add((workflow, job_id))
            matched.update((workflow, n) for n in needs_closure(workflow, job_id))
            job = workflow.jobs[job_id]
            triggers = effective_triggers(repo, workflow)
            filtered = [e for e in pr_events(triggers)
                        if set(triggers[e]) & {"paths", "paths-ignore", "branches-ignore"}]
            if filtered:
                repo.add("required-check-skippable", "medium", workflow.path, line_of(mapping(workflow.data.get("jobs")), job_id),
                         "Required check `%s` comes from a workflow with a path or branch filter." % context_name,
                         "A workflow skipped by a filter leaves the check Pending and blocks the merge. (This is "
                         "the opposite of a job skipped by `if:`, which reports Success.)",
                         "Drop the filter and skip inside the job instead, or do not require it.")
            gate = has_status_function(job.get("if"))
            ran = pr_runs(repo, workflow, job_id)
            if pr_events(triggers) and job.get("if") is not None and not gate and ran is not True:
                repo.add("required-check-skippable", "high" if ran is False else "medium",
                         workflow.path, line_of(job, "if"),
                         "Required check `%s` has a job-level `if:`: %s" % (context_name, str(job["if"])[:100]),
                         "When the job is skipped it reports Success and the pull request can merge.",
                         "Require an `if: always()` gate job that checks the result instead.")

    if not complete:
        repo.skip("test jobs that are not required", "the list of required checks is incomplete")
    elif not required:
        repo.add("check-not-required", "high", "%s@%s" % (slug, branch), 0,
                 "The default branch has no required status checks.",
                 "A pull request can be merged while every job is red.",
                 "Require your test job, or an `if: always()` gate job, in a ruleset.")
    else:
        for (workflow, job_id), (tools, _) in jobs.items():
            kinds = {kind for kind, _ in tools.values()} & {"test", "security"}
            if kinds and (workflow, job_id) in names and (workflow, job_id) not in matched \
                    and pr_events(effective_triggers(repo, workflow)):
                repo.add("check-not-required", "medium", workflow.path,
                         line_of(mapping(workflow.data.get("jobs")), job_id),
                         "%s job `%s` is not a required status check." %
                         (sorted(kinds)[0].capitalize(), job_name(job_id, workflow.jobs[job_id])),
                         "It can be red and the pull request still merges.",
                         "Require it, or add it to the `needs:` of a required gate job.")
    return True


def scan(repo, gh_slug=None, runner=subprocess.run):
    """Run every check. Returns True when at least one thing was actually checked."""
    repo.parse()
    jobs = {}
    for workflow in repo.workflows:
        for job_id, job in workflow.jobs.items():
            jobs[(workflow, job_id)] = analyse_job(repo, workflow, job_id, job)
    for check in (check_not_running, check_swallowed, check_gates, check_deploys):
        check(repo, jobs)
    checked = bool(repo.workflows)
    if gh_slug:
        if not repo.workflows:
            repo.skip("required checks of %s" % gh_slug, "no workflow file could be read to compare with")
        else:
            check_required(repo, jobs, gh_slug, runner)
    return checked


# ---------------------------------------------------------------- demo

DEMO_FILES = {".github/workflows/ci.yml": """\
name: ci
on:
  pull_request:
  push:
    branches: [main]
jobs:
  unit:
    name: unit tests
    runs-on: ubuntu-latest
    steps:
      - run: pytest | tee pytest.log
  integration:
    if: github.ref != 'refs/heads/main' && github.event_name == 'push'
    runs-on: ubuntu-latest
    steps:
      - run: go test ./...
  e2e:
    if: github.event.pull_request.draft == false
    runs-on: ubuntu-latest
    steps:
      - run: npx playwright test
  scan:
    runs-on: ubuntu-latest
    steps:
      - run: semgrep scan --config p/default
      - uses: aquasecurity/trivy-action@v0
        with:
          scan-type: fs
  all-green:
    needs: [unit, e2e, scan]
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
  deploy:
    needs: [scan]
    runs-on: ubuntu-latest
    steps:
      - run: kubectl apply -f k8s/
  fuzz-tests:
    if: vars.RUN_FUZZ == 'true'
    runs-on: ubuntu-latest
    steps:
      - run: go test -fuzz=Fuzz ./parser
  healthy:
    name: healthy lint
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: ruff check . | tee ruff.log
""", ".github/workflows/nightly.yml": """\
name: perf
on: [pull_request]
jobs:
  load-test:
    if: contains(github.event.pull_request.labels.*.name, 'perf')
    runs-on: ubuntu-latest
    steps:
      - run: make test-load
""", ".github/workflows/docs.yml": """\
name: docs
on:
  pull_request:
    paths: ['docs/**']
jobs:
  docs-check:
    runs-on: ubuntu-latest
    steps:
      - run: shellcheck scripts/*.sh
"""}

DEMO_API = {
    "repos/demo-owner/demo-project": {"default_branch": "main"},
    "repos/demo-owner/demo-project/branches/main": {"protected": True, "protection": {"required_status_checks": {
        "contexts": ["all-green", "e2e-old", "docs-check"],
        "checks": [{"context": "all-green", "app_id": 15368}, {"context": "e2e-old", "app_id": 15368},
                   {"context": "docs-check", "app_id": 15368}]}}},
    "repos/demo-owner/demo-project/rules/branches/main?per_page=100&page=1": [],
}


def demo_runner(args, **_):
    return subprocess.CompletedProcess(args, 0, json.dumps(DEMO_API[args[4]]), "")


# ---------------------------------------------------------------- output

SECRET = re.compile(r"(?i)\b(gh[pousr]_\w{16,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[\w\-]{10,}|sk-[\w\-]{20,})"
                    r"|((?:token|password|passwd|secret|api[_\-]?key)(?:[=:]\s*|\s+)['\"]?)(?![$'\"\-])[^\s'\"`]{6,}")


def clean(text):
    """Drop terminal escapes, bidi and other control characters from anything scanned, and hide
    anything that looks like a literal credential quoted from a command."""
    plain = "".join(c for c in " ".join(str(text).split()) if unicodedata.category(c)[0] != "C")
    return SECRET.sub(lambda m: (m.group(2) or "") + "[hidden]", plain)


def report_text(findings, not_checked, demo, color):
    out = []
    if demo:
        out.append("DEMO DATA: built-in fake workflows, not your repository.\n")
    paint = {"high": "31", "medium": "33", "low": "36"}
    wrap = lambda label, text: textwrap.fill(text, 80, initial_indent=label, subsequent_indent=" " * len(label),
                                             break_on_hyphens=False)
    for f in findings:
        tag = f["severity"].upper()
        if color:
            tag = "\033[%sm%s\033[0m" % (paint[f["severity"]], tag)
        out.append("%s  %s\n  %s" % (tag, f["check"], f["where"]))
        out.append(wrap("  ", f["what"]))
        out.append(wrap("  Why: ", f["why"]))
        out.append(wrap("  Fix: ", f["fix"]) + "\n")
    if not_checked:
        out.append("NOT CHECKED")
        out.extend(wrap("  - ", "%s: %s" % (n["what"], n["reason"])) for n in not_checked)
        out.append("")
    counts = ", ".join("%d %s" % (sum(f["severity"] == s for f in findings), s) for s in reversed(SEVERITIES))
    out.append("%d findings (%s), %d not checked." % (len(findings), counts, len(not_checked)))
    return "\n".join(out)


def find_repos(path):
    if os.path.isdir(os.path.join(path, ".github", "workflows")):
        return [read_repo(path, "")], []
    repos, problems = [], []
    for entry in sorted(os.listdir(path)):
        child = os.path.join(path, entry)
        try:
            if not os.path.isdir(child) or os.path.islink(child):
                continue
            os.listdir(child)
            github = os.path.join(child, ".github")
            if os.path.isdir(github) and "workflows" in os.listdir(github):
                repos.append(read_repo(child, entry))
        except OSError as exc:
            problems.append({"what": entry, "reason": "could not read the folder: %s" % exc.__class__.__name__})
    return repos, problems


def main(argv=None, runner=subprocess.run):
    parser = argparse.ArgumentParser(prog=TOOL, description="Find GitHub Actions checks that are green "
                                                            "because they never really ran.")
    parser.add_argument("path", nargs="?", default=".", help="a repository, or a folder of repositories")
    parser.add_argument("--demo", action="store_true", help="run over built-in fake data")
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    parser.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 on a finding at or above this")
    parser.add_argument("--gh", metavar="OWNER/REPO", help="also read required checks with `gh api` (GET only)")
    parser.add_argument("--default-branch", help="default branch name (else read from .git, else main/master)")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)

    not_checked = []
    if args.demo:
        repos, args.gh, runner = [Repo("", DEMO_FILES, "main")], "demo-owner/demo-project", demo_runner
    else:
        if args.gh and not re.fullmatch(r"[\w.\-]+/[\w.\-]+", args.gh):
            parser.error("--gh takes OWNER/REPO")
        try:
            repos, not_checked = find_repos(args.path)
        except OSError as exc:
            sys.stderr.write("%s: cannot read %s: %s\n" % (TOOL, clean(args.path), exc.strerror))
            return 2
        if args.gh and len(repos) != 1:
            parser.error("--gh needs exactly one repository, found %d" % len(repos))
    findings, checked = [], False
    for repo in repos:
        if args.default_branch:
            repo.defaults = [args.default_branch]
        if args.gh and not args.demo:
            repo.slug = args.gh
        checked = scan(repo, args.gh, runner) or checked
        findings += repo.findings
        not_checked += repo.not_checked

    findings = [{k: clean(v) for k, v in f.items()} for f in findings]
    findings.sort(key=lambda f: (-SEVERITIES.index(f["severity"]), f["check"], f["where"]))
    not_checked = [{k: clean(v) for k, v in n.items()} for n in not_checked]
    if not checked and not not_checked:
        not_checked = [{"what": clean(args.path), "reason": "no .github/workflows folder found"}]

    if args.json:
        print(json.dumps({"tool": TOOL, "version": VERSION, "demo": args.demo,
                          "findings": findings, "not_checked": not_checked}, indent=2))
    else:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        print(report_text(findings, not_checked, args.demo, color))
    if not checked:
        return 2
    if args.fail_on and any(SEVERITIES.index(f["severity"]) >= SEVERITIES.index(args.fail_on) for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
