#!/usr/bin/env python3
"""Claude Code hook: nothing leaves the machine unless the human just said so.

One file, three events: UserPromptSubmit records whether your own latest prompt carries a
go-ahead phrase, Stop clears it, and PreToolUse checks outbound calls against it. Without a
go-ahead an outbound call is denied. With one the hook answers "ask", so you still get a dialog.

A seat belt against mistakes, not a security boundary: see the README for what gets past it.
It fails closed: if it crashes or cannot read its config, the call or prompt is blocked (exit 2).

Settings: LOOKS_FINE_STATE_DIR (default ~/.claude/looks-fine-state), and an optional
go_ahead.json beside this file or at LOOKS_FINE_GO_AHEAD_CONFIG.
"""
import json
import os
import re
import shlex
import sys
import time

# --- shared shell parser (identical in go_ahead.py, read_only_cloud.py, cost_cap.py) ---
KEYWORDS = {"if", "then", "elif", "else", "do", "while", "until", "!", "{", "}", "coproc"}
MAX_COMMAND = 50_000  # longer than this is refused, not parsed
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash"}
# wrapper name: its flags that take the next word as a value
WRAPPERS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-r", "-t", "-D", "-R", "-T", "--user", "--group"},
    "doas": {"-u", "-C"}, "nice": {"-n", "--adjustment"}, "nohup": set(), "setsid": set(),
    "stdbuf": {"-i", "-o", "-e"}, "ionice": {"-c", "-n", "-p"}, "command": set(),
    "exec": {"-a"}, "builtin": set(), "noglob": set(), "nocorrect": set(), "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "time": {"-f", "-o"},
    "xargs": {"-I", "-J", "-R", "-S", "-n", "-P", "-a", "-d", "-E", "-L", "-s", "--max-args", "--max-procs",
              "--arg-file", "--delimiter", "--replace"},
    "flock": {"-w", "--timeout", "-E"}, "watch": {"-n", "--interval"},
}
SSH_VALUE_FLAGS = set("-i -p -l -o -F -J -L -R -D -b -c -e -m -O -Q -S -W -w -B -E -I".split())


def closing_paren(text, i):
    """Index of the ")" that closes a "(" just before position i, respecting quotes."""
    depth, heredocs = 1, []
    while i < len(text):
        c = text[i]
        # a heredoc body or a comment may hold a lone apostrophe or bracket: step over both
        shift = "((" in text[max(0, i - 80):i] and "))" not in text[max(0, i - 80):i].rsplit("((", 1)[1]
        if text.startswith("<<", i) and not text.startswith("<<<", i) and text[i - 1] != "<" and not shift:
            found = re.match(r"<<-?[ \t]*\\?(['\"]?)([\w-]+)\1", text[i:])
            if found:
                heredocs.append(found.group(2))
                i += found.end()
                continue
        if c == "\n" and heredocs:
            for word in heredocs:
                found = re.compile(r"^\t*%s$" % re.escape(word), re.M).search(text, i + 1)
                if not found:
                    raise ValueError("unterminated heredoc")
                i = found.end()
            heredocs = []
            continue
        if c == "#" and text[i - 1] in " \t\n" and text[i - 2:i - 1] != "\\":
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if c in "'\"`":
            end = i + 1
            while end < len(text) and text[end] != c:
                end += 2 if text[end] == "\\" and c != "'" else 1
            i = end + 1
            continue
        depth += (c == "(") - (c == ")")
        if depth == 0:
            return i
        i += 1
    raise ValueError("unbalanced parenthesis")


def block_end(text, i, opener, closer, subs):
    """Index of the closer of a "${" or "$[" block whose body starts at i. Unclear means ValueError."""
    if opener == "{" and text[i:i + 1] in ("", " ", "\t", "\n", "|"):
        raise ValueError("unclear ${ block")
    depth = 1
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
        elif c == "'":
            i = text.index("'", i + 1) + 1
        elif c == "`" or text.startswith(("$(", "<(", ">("), i):
            i = substitution(text, i, subs)
        elif c == '"':
            i = quoted(text, i, subs)[1]
        else:
            depth += (c == opener) - (c == closer)
            if depth == 0:
                return i
            i += 1
    raise ValueError("unterminated block")


def substitution(text, i, subs):
    """If a command substitution starts at i, store its body and return the next index."""
    if text.startswith(("$(", "<(", ">("), i):
        end = closing_paren(text, i + 2)
        # "$((...))" is arithmetic: keep both brackets so split_script sees "((" and knows
        arithmetic = text.startswith("$((", i) and text[end - 1] == ")"
        subs.append(text[i + 1:end + 1] if arithmetic else text[i + 2:end])
        return end + 1
    if text[i] == "`":
        end = i + 1
        while end < len(text) and text[end] != "`":
            end += 2 if text[end] == "\\" else 1
        if end >= len(text):
            raise ValueError("unbalanced backtick")
        subs.append(text[i + 1:end].replace("\\`", "`"))
        return end + 1
    return None


def quoted(text, i, subs):
    """Consume a quoted string starting at i. Return (text to keep, next index)."""
    if text[i] == "'":
        end = text.index("'", i + 1)
        return text[i:end + 1], end + 1
    if text.startswith("$'", i):
        end = i + 2
        while end < len(text) and text[end] != "'":
            end += 2 if text[end] == "\\" else 1
        if end >= len(text):
            raise ValueError("unbalanced quote")
        body = text[i + 2:end].encode("latin-1", "backslashreplace").decode("unicode_escape", "replace")
        return shlex.quote(body), end + 1
    out, i = ['"'], i + 1
    while i < len(text):
        if text[i] == "\\":
            out.append(text[i:i + 2])
            i += 2
            continue
        if text[i] == '"':
            return "".join(out) + '"', i + 1
        end = substitution(text, i, subs) if text[i] == "`" or text.startswith("$(", i) else None
        if end is None:
            out.append(text[i])
            i += 1
        else:
            out.append("$SUB")
            i = end
    raise ValueError("unbalanced quote")


def read_word(text, i, subs):
    """Read one redirect or heredoc word starting at i."""
    while i < len(text) and text[i] in " \t":
        i += 1
    out = []
    while i < len(text) and text[i] not in " \t\n;&|<>()":
        if text[i] in "'\"" or text.startswith("$'", i):
            part, i = quoted(text, i, subs)
        elif text[i] == "`" or text.startswith("$(", i):
            part, i = "$SUB", substitution(text, i, subs)
        elif text[i] == "\\":
            part, i = text[i:i + 2], i + 2
        else:
            part, i = text[i], i + 1
        out.append(part)
    words = shlex.split("".join(out))
    return (words[0] if words else ""), i


def split_script(text):
    """Split shell text into simple commands plus the bodies of command substitutions."""
    segments, subs, buf, pending = [], [], [], []
    seg = {"redirects": [], "stdin": [], "piped": False}
    i = 0
    # "data": words inside (( )), name=( ) or [[ ]] are values, so a variable there runs nothing
    data_end, in_test = -1, False
    arithmetic_end = -1  # "<<" before this index is a shift, not a heredoc
    cases, pattern = 0, False  # inside "case", and waiting for a pattern such as "*)"

    def flush(piped, closer=""):
        nonlocal in_test, cases, pattern
        words = shlex.split("".join(buf))
        buf.clear()
        in_test = in_test or [w for w in words if w not in KEYWORDS][:1] == ["[["]
        real = [w for w in words if w not in KEYWORDS]
        is_pattern = pattern and closer in (")", "|")
        if words or seg["redirects"]:
            segments.append(dict(seg, argv=words, data=in_test or i <= data_end, pattern=is_pattern))
        if real[:1] == ["case"] and "in" in real:
            cases, pattern = cases + 1, closer != ")"
        elif real[:1] == ["esac"]:
            cases, pattern = max(cases - 1, 0), False
        elif is_pattern and closer == ")":
            pattern = False
        if closer in (";;", ";&", ";;&") and cases:
            pattern = True
        in_test = in_test and "]]" not in words
        seg.update(redirects=[], stdin=[], piped=piped)

    while i < len(text):
        c = text[i]
        if c == "\\":
            if text[i + 1:i + 2] != "\n":
                buf.append(text[i:i + 2])
            i += 2
        elif c in "'\"" or text.startswith("$'", i):
            part, i = quoted(text, i, subs)
            buf.append(part)
        elif c == "`" or text.startswith(("$(", "<(", ">("), i):
            i = substitution(text, i, subs)
            buf.append("$SUB")
        elif text.startswith(("${", "$["), i):
            end = block_end(text, i + 2, text[i + 1], "}" if text[i + 1] == "{" else "]", subs)
            buf.append(shlex.quote(text[i:end + 1]))
            i = end + 1
        elif c == "#" and (not buf or buf[-1] in (" ", "\t")):
            while i < len(text) and text[i] != "\n":
                i += 1
        elif text.startswith("<<<", i):
            word, i = read_word(text, i + 3, subs)
            seg["stdin"].append(word)
        elif text.startswith("<<", i) and i > arithmetic_end:
            if re.search(r"(^|\s)[A-Za-z_]\w*\[[^\]]*$", "".join(buf)):
                raise ValueError("unclear << inside a subscript")
            strip = text[i + 2:i + 3] == "-"
            raw_start = i + 2 + strip
            word, i = read_word(text, raw_start, subs)
            if not word:
                raise ValueError("unclear heredoc")
            literal = any(q in text[raw_start:i] for q in "'\"\\")
            pending.append((word, literal, strip, seg["stdin"]))
        elif c in "<>" or text.startswith("&>", i):
            op = re.match(r"&>>?|>>|>&|>\||<&|<>|>|<", text[i:]).group()
            if buf and re.search(r"(^|\s)\d+$", "".join(buf)):
                joined = re.sub(r"\d+$", "", "".join(buf))
                buf[:] = [joined]
            word, i = read_word(text, i + len(op), subs)
            seg["redirects"].append((op, word))
        elif c == "\n":
            i += 1
            for word, literal, strip, target in pending:
                body = []
                while i < len(text):
                    end = text.find("\n", i)
                    end = len(text) if end < 0 else end
                    line, i = text[i:end], end + 1
                    if (line.lstrip("\t") if strip else line) == word:
                        break
                    body.append(line)
                else:
                    raise ValueError("unterminated heredoc")
                body = "\n".join(body)
                target.append(body)
                if not literal:
                    j = 0
                    while j < len(body):
                        end = substitution(body, j, subs) if body[j] == "`" or body.startswith("$(", j) else None
                        j = end if end is not None else j + 1
            pending.clear()
            flush(False)
        elif c in ";&|()":
            if c == "(" and (text.startswith("((", i) or re.search(r"(^|\s)[A-Za-z_]\w*\+?=$", "".join(buf))):
                end = closing_paren(text, i + 1)
                if text[end - 1] == ")" or not text.startswith("((", i):
                    data_end = max(data_end, end)
                    if text.startswith("((", i):
                        arithmetic_end = max(arithmetic_end, end)
            op = re.match(r"&&|\|\||\|&|;;&|;;|;&|[;&|()]", text[i:i + 3]).group()
            # "x | (bash)": the shell inside the brackets still reads the pipe
            flush(op in ("|", "|&") or op == "(" and seg["piped"] and not "".join(buf).strip(), op)
            i += len(op)
        else:
            buf.append(c)
            i += 1
    flush(False)
    if pending:
        raise ValueError("unterminated heredoc")
    return segments, subs


def skip_flags(args, value_flags):
    """Return args with leading flags (and their values) removed."""
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] != "-":
        if args[i] == "--":
            return args[i + 1:]
        step = 2 if args[i] in value_flags else 1
        if step == 1 and not args[i].startswith("--"):  # combined: "-nu root", "-rn 1"
            for pos, letter in enumerate(args[i][1:], 1):
                if "-" + letter in value_flags:
                    step = 2 if pos == len(args[i]) - 1 else 1
                    break
        i += step
    return args[i:]


def commands(text, depth=0, pod=False):
    """Yield every command that running this shell text would start, as far as text shows."""
    if depth > 8:
        raise ValueError("too deeply nested")
    segments, subs = split_script(text)
    for sub in subs:
        yield from commands(sub, depth + 1, pod)
    for seg in segments:
        yield from unwrap(seg["argv"], seg, depth, pod)


# a whole script that is one substitution, or only variables: nobody can read it
BLIND = re.compile(r"\s*(\$\(.*\)|`.*`|(\$(\w+|\{[^{}]*\}|[@*])\s*)+)\s*", re.S)


def script_commands(script, seg, depth, pod):
    """The commands of a script handed to eval, "sh -c" or a shell's stdin."""
    if BLIND.fullmatch(script):
        yield dict(seg, argv=[], pod=pod, blind=True)
    yield from commands(script, depth + 1, pod)


def unwrap(argv, seg, depth, pod):
    if depth > 8:
        raise ValueError("too deeply nested")
    while argv and (argv[0] in KEYWORDS or re.match(r"[A-Za-z_]\w*\+?=", argv[0])):
        argv = argv[1:]
    if argv[:1] == ["function"]:
        argv = argv[2:]
        while argv[:1] == ["{"]:
            argv = argv[1:]
    if not argv:
        if seg["redirects"]:
            yield dict(seg, argv=[], pod=pod)
        return
    name = argv[0].rsplit("/", 1)[-1].lower()
    rest = argv[1:]
    if name == "env":
        while rest:
            attached = re.match(r"(?:-[a-zA-Z0]*?S|--split-string=)(.+)", rest[0], re.S)
            if attached:
                rest = shlex.split(attached.group(1)) + rest[1:]
            elif rest[0] in ("-S", "--split-string") and len(rest) > 1:
                rest = shlex.split(rest[1]) + rest[2:]
            elif rest[0] in ("-u", "--unset", "-C", "--chdir"):
                rest = rest[2:]
            elif rest[0].startswith("-") or "=" in rest[0]:
                rest = rest[1:]
            else:
                break
        yield from unwrap(rest, seg, depth + 1, pod) if rest else [dict(seg, argv=["env"], pod=pod)]
        return
    if name in WRAPPERS and not (name == "command" and rest[:1] in (["-v"], ["-V"])):
        rest = skip_flags(rest, WRAPPERS[name])
        if name in ("timeout", "flock"):
            rest = rest[1:]  # the duration or the lock file
        if rest[:1] == ["-c"] and name == "flock" or name == "watch":
            yield from commands(" ".join(rest[1:] if rest[:1] == ["-c"] else rest), depth + 1, pod)
        else:
            yield from unwrap(rest, seg, depth + 1, pod)
        return
    if name == "eval":
        yield from script_commands(" ".join(rest), seg, depth, pod)
        return
    if name in SHELLS:
        for i, arg in enumerate(rest):
            if re.match(r"-[a-zA-Z]*c[a-zA-Z]*$", arg):
                script = skip_flags(rest[i + 1:], set())
                if script:
                    yield from script_commands(script[0], seg, depth, pod)
                return
        operands = skip_flags(rest, {"-o", "-O"})
        if operands[:1] == ["$SUB"]:  # the script is what another command prints: bash <(curl ...)
            yield dict(seg, argv=operands[:1], pod=pod, blind=True)
        flags = rest[:len(rest) - len(operands)]
        # no script file, "-" or "-s": the script is stdin
        if operands[:1] in ([], ["-"]) or any(re.match(r"-[a-zA-Z]*s[a-zA-Z]*$", f) for f in flags):
            if seg["stdin"]:
                for body in seg["stdin"]:
                    yield from script_commands(body, seg, depth, pod)
                return
            yield dict(seg, argv=argv, pod=pod, opaque_shell=True)
            return
    if name in ("source", ".") and rest[:1] == ["$SUB"]:
        yield dict(seg, argv=rest[:1], pod=pod, blind=True)
    if name == "ssh":
        remote = skip_flags(rest, SSH_VALUE_FLAGS)[1:]
        remote = skip_flags(remote, set())
        if remote:
            yield from commands(" ".join(remote), depth + 1, pod)
        else:
            for body in seg["stdin"]:
                yield from commands(body, depth + 1, pod)
    if name == "find":
        for i, arg in enumerate(rest):
            if arg in ("-exec", "-execdir", "-ok", "-okdir"):
                inner = []
                for word in rest[i + 1:]:
                    if word in (";", "+"):
                        break
                    inner.append(word)
                yield from unwrap(inner, seg, depth + 1, pod)
    yield dict(seg, argv=argv, pod=pod)
    if name in ("kubectl", "oc") and "exec" in rest and "--" in rest:
        # redirects written outside the exec are local ones
        yield from unwrap(rest[rest.index("--") + 1:], dict(seg, redirects=[]), depth + 1, True)

# programs whose arguments are text or data to them, so a CLI name there starts nothing
DATA_PROGRAMS = set(
    "echo printf grep egrep fgrep rg ag ack cat less more head tail ls which whereis type hash command man "
    "apropos brew apt apt-get yum dnf apk pip pip3 git gh jq yq sed sort uniq wc cut tr test [ [[ : export "
    "local declare typeset readonly unset read logger mkdir touch cp mv rm ln chmod diff stat file dirname "
    "basename realpath readlink ssh code vim vi nano open pgrep history find cd pushd popd true false make".split())


def odd_program(word):
    """True if braces, a glob or "=name" decide which program runs."""
    if word in ("[", "[[", "{", "}"):
        return False
    base = re.sub(r"\$\{[^{}]*\}", "$V", word).rsplit("/", 1)[-1]
    return re.search(r"[*?{}\[\]]|^=", base) is not None


def carried(argv, names):
    """Commands naming one of "names" that are handed to a program nobody here knows."""
    program = argv[0].rsplit("/", 1)[-1].lower()
    runs_args = program == "git" and any(a in ("-c", "foreach", "run", "--exec", "-x", "filter-branch") or
                                          "alias." in a for a in argv)
    if (program in names or program in DATA_PROGRAMS) and not runs_args:
        return
    mentioned = re.compile(r"(?<![\w-])(%s)(?![\w-])" % "|".join(map(re.escape, names)), re.I)
    for i, word in enumerate(argv[1:], 1):
        if re.search(r"\s", word):
            if mentioned.search(word):  # a script in one argument: su -c, trap, busybox sh -c
                for seg in commands(re.sub(r"^-{0,2}[\w.-]+=!?", "", word), 1):
                    if seg["argv"] and seg["argv"][0].rsplit("/", 1)[-1].lower() in names:
                        yield seg["argv"]
        elif ("/" not in word or word.startswith(("/", "./"))) and word.rsplit("/", 1)[-1].lower() in names:
            if i + 1 < len(argv) and not argv[i - 1].startswith("--"):
                yield argv[i:]
# --- end shared shell parser ---

DEFAULT_CONFIG = {
    "phrases": ["go ahead"],
    # regexes on the whole tool name, on top of the built-in MCP rule below
    "tool_patterns": [],
    # extra outbound commands, as the first words of the command, e.g. ["slackcat"]
    "extra_commands": [],
    "allow_in_subagents": False,
}
MAX_AGE_SECONDS = 3600

SEND_WORDS = {"send", "post", "reply", "publish", "upload", "create", "add", "comment", "update", "edit",
              "delete", "remove", "merge", "submit", "share", "invite", "approve", "transition", "forward",
              "push", "write", "put", "insert", "upsert", "set", "respond", "fork", "move", "copy", "rename",
              "trash", "archive", "close", "resolve", "schedule", "accept", "decline", "run", "execute",
              "trigger", "deploy", "revoke", "grant", "apply", "enable", "disable", "cancel", "retry",
              "switch", "restore", "unpublish", "install"}
READ_WORDS = {"get", "list", "search", "read", "find", "query", "fetch", "describe", "lookup", "check"}

GH_READS = {"view", "list", "status", "diff", "checks", "checkout", "clone", "download", "watch", "get"}
GH_READ_GROUPS = {"search", "browse", "status", "version", "help", "completion"}
CURL_DATA = ("--data", "--form", "--upload-file", "--json")
NEGATION = re.compile(r"\b(not|no|never|without|unless|until|after|before|once|if|when|yet|wait|hold|stop|"
                      r"cancel)\b|n['\u2019]t\b")
FILLERS = re.compile(r"^(?:(?:yes|yeah|yep|ok|okay|sure|please|great|good|lgtm|looks good|now|then|so|"
                     r"and|also|alright|you can|you may)\b[\s,:-]*)+")
CALLED_OFF = re.compile(r"\b(do not|don['\u2019]?t|not yet|never|hold off|hold on|wait|cancel)\b")
OUTBOUND_PROGRAMS = {"git", "hub", "gh", "curl", "wget", "mail", "mailx", "sendmail", "mutt", "msmtp", "scp", "rsync",
                     "sftp"}
MACHINE_TEXT = ("<task-notification", "<cross-session-message", "another claude session sent a message",
                "<system-reminder", "[system", "<local-command", "<artifact-")


def load_config():
    path = os.environ.get("LOOKS_FINE_GO_AHEAD_CONFIG") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "go_ahead.json")
    config = dict(DEFAULT_CONFIG)
    if os.path.exists(path):
        with open(path, encoding="utf-8") as handle:
            user = json.load(handle)
        unknown = set(user) - set(DEFAULT_CONFIG)
        if unknown:
            raise ValueError("unknown config key")
        config.update(user)
    for key in ("phrases", "tool_patterns"):
        if not all(isinstance(v, str) and v.strip() for v in config[key]):
            raise ValueError(key)
    if not all(isinstance(c, list) and c and all(isinstance(w, str) for w in c) for c in config["extra_commands"]):
        raise ValueError("extra_commands")
    return config


def said_go_ahead(prompt, phrases):
    """True only for a go-ahead the human plainly typed. Doubt means False."""
    if any(marker in prompt.lower() for marker in MACHINE_TEXT):
        return False
    text = re.sub(r"<pasted_content[^>]*>.*?</pasted_content[^>]*>", " ", prompt, flags=re.S)
    text = re.sub(r"<pasted_content.*", " ", text, flags=re.S)  # unclosed paste
    text = re.sub(r"```.*?(```|\Z)", " ", text, flags=re.S)
    text = re.sub(r"`[^`\n]*`|\"[^\"\n]*\"|\u201c[^\u201d\n]*\u201d", " ", text)
    lines = [ln.strip().lower() for ln in text.splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith(">")]
    if not lines:
        return False
    sentences = [s.strip() for ln in lines for s in re.findall(r"[^.!?;]+[.!?;]*", ln)]
    if any(re.match(r"(no|nope|wait|stop|don['\u2019]?t|do not|hold|cancel|actually|never ?mind)\b", s)
           for s in sentences):
        return False
    if CALLED_OFF.search("\n".join(lines)):
        return False
    # Only the first typed line counts: an unmarked paste usually comes after it.
    for sentence in re.findall(r"[^.!?;]+[.!?;]*", lines[0]):
        sentence = FILLERS.sub("", sentence.strip())
        if sentence.endswith("?") or NEGATION.search(sentence):
            continue
        for phrase in phrases:
            if re.match(re.escape(phrase.lower()) + r"(?![\w-])", sentence):
                return True
    return False


def state_dir():
    return os.path.abspath(os.path.expanduser(
        os.environ.get("LOOKS_FINE_STATE_DIR") or "~/.claude/looks-fine-state"))


def state_file(session_id):
    return os.path.join(state_dir(), re.sub(r"[^\w-]", "_", str(session_id))[:100] + ".json")


def clear(path):
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def record(data, config):
    path = state_file(data.get("session_id"))
    clear(path)  # first, so a failure below cannot leave an old approval behind
    if not said_go_ahead(str(data.get("prompt", "")), config["phrases"]):
        return
    os.makedirs(state_dir(), mode=0o700, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump({"prompt_id": data.get("prompt_id"), "time": time.time()}, handle)


def approved(data):
    try:
        with open(state_file(data.get("session_id")), encoding="utf-8") as handle:
            state = json.load(handle)
    except (OSError, ValueError):
        return False
    then, now = state.get("prompt_id"), data.get("prompt_id")
    if then and now and then != now:
        return False
    return time.time() - state.get("time", 0) < MAX_AGE_SECONDS


def curl_sends(args):
    method, data, get = None, False, False
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-X", "--request") and i + 1 < len(args):
            method = args[i + 1]
            i += 1
        elif arg.startswith("--request="):
            method = arg.split("=", 1)[1]
        elif arg.startswith(CURL_DATA):
            data = True
        elif arg == "--get":
            get = True
        elif re.match(r"-[A-Za-z]", arg):
            for pos, letter in enumerate(arg[1:], 1):
                if letter == "X":
                    method = arg[pos + 1:] or (args[i + 1] if i + 1 < len(args) else "")
                elif letter in "dFT":
                    data = True
                elif letter == "G":
                    get = True
                if letter in "XdFTHoubAemKw":  # takes a value: the rest of the word is not flags
                    break
        i += 1
    if method:
        return method.upper() not in ("GET", "HEAD", "OPTIONS")
    return data and not get


def outbound_command(argv, config):
    """Name the outbound action this command performs, or None."""
    if not argv:
        return None
    for extra in config["extra_commands"]:
        if [argv[0].rsplit("/", 1)[-1].lower()] + argv[1:len(extra)] == extra:
            return "a configured outbound command"
    name, args = argv[0].rsplit("/", 1)[-1].lower(), argv[1:]
    words = [a for a in args if not a.startswith("-")]
    if name in ("git-push", "git-send-email"):
        return name
    if name in ("git", "hub"):  # hub passes git commands through
        if any(a.startswith("alias.") and "push" in a for a in args):
            return "a git alias that pushes"
        rest = skip_flags(args, {"-C", "-c", "--git-dir", "--work-tree", "--namespace"})
        if rest[:1] in (["push"], ["send-email"], ["send-pack"]):
            return "git " + rest[0]
        if rest[:1] in (["subtree"], ["lfs"]) and "push" in rest[1:]:
            return "git %s push" % rest[0]
    elif name == "gh":
        rest = skip_flags(args, {"-R", "--repo", "--hostname"})
        if not rest or "--help" in rest or rest[0] in GH_READ_GROUPS:
            return None
        if rest[0] == "api":
            methods, fields = [], False
            for i, a in enumerate(rest):
                value = rest[i + 1] if i + 1 < len(rest) else ""
                if a.startswith("--method"):
                    methods.append(a.split("=", 1)[1] if "=" in a else value)
                elif re.match(r"--(field|raw-field|input)", a):
                    fields = True
                elif re.match(r"-[A-Za-z]", a):  # short flags may be combined: -iXDELETE
                    for pos, letter in enumerate(a[1:], 1):
                        if letter == "X":
                            methods.append(a[pos + 1:].lstrip("=") or value)
                        fields = fields or letter in "fF"
                        if letter in "XfFHqt":
                            break
            if (methods and methods[-1].upper() != "GET") or (not methods and fields):
                return "a GitHub API write"
            return None
        if len(rest) < 2 or rest[1] not in GH_READS:
            return "a gh write"
    elif name == "curl":
        return "an HTTP write" if curl_sends(args) else None
    elif name == "wget":
        if any(re.match(r"--(post-|body-|method=(?!get))", a, re.I) for a in args):
            return "an HTTP write"
    elif name in ("http", "https", "xh"):
        if any(w.upper() in ("POST", "PUT", "PATCH", "DELETE") for w in words):
            return "an HTTP write"
    elif name in ("mail", "mailx", "sendmail", "mutt", "msmtp"):
        return "email"
    elif name in ("scp", "rsync"):
        if words and re.match(r"[\w.@-]+:", words[-1]):
            return "a remote copy"
    elif name == "sftp":
        return "a remote copy"
    elif name in ("aws", "gsutil", "gcloud"):
        for i, word in enumerate(words):
            # the first path after the verb is the source; a bucket anywhere later is a destination
            if word in ("cp", "mv", "sync", "rsync") and any(re.match(r"(s3|gs)://", w) for w in words[i + 2:]):
                return "an upload"
        if re.search(r"\b(sns publish|ses(v2)? send|sqs send-message|pubsub topics publish)", " ".join(words)):
            return "a published message"
    elif name in ("npm", "pnpm", "yarn", "cargo", "docker", "podman", "gem", "twine"):
        # any word, so "npm --access public publish" and "docker image push" count
        if "publish" in words or "push" in words or "--push" in args or name == "twine" and "upload" in words:
            return "a publish"
    return None


def outbound_tool(tool, config):
    if any(re.search(p, tool) for p in config["tool_patterns"]):
        return "a configured outbound tool"
    if tool.startswith("mcp__"):
        action = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", tool.split("__")[-1]).lower()
        words = [w for w in re.split(r"[_\-]+", action) if w]
        if words[:1] and (words[0] not in READ_WORDS or {"or", "and"} & set(words)) and SEND_WORDS & set(words):
            return "an MCP write"
    return None


def outbound_bash(command, config):
    try:
        for seg in commands(command):
            action = outbound_command(seg["argv"], config)
            # not every "$PYTHON" x.py: only a whole script that is piped in or substituted
            if seg.get("blind") or seg.get("opaque_shell") and seg["piped"]:
                action = "running a script that cannot be read"
            if seg["argv"] and not seg.get("data"):
                if not seg.get("pattern") and odd_program(seg["argv"][0]):
                    action = "running a program named by braces or a glob"
                for argv in carried(seg["argv"], OUTBOUND_PROGRAMS):
                    action = action or outbound_command(argv, config)
            if action:
                return action
    except (ValueError, RecursionError):
        return "a command that could not be parsed"
    return None


def tampers(tool, tool_input):
    """True if the call touches the approval state or this hook, which only the human may do."""
    guarded = [os.path.realpath(state_dir())]
    me = os.path.realpath(__file__)
    path = tool_input.get("file_path") or tool_input.get("notebook_path")
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        if not isinstance(path, str):
            return False
        real = os.path.realpath(path)
        return real == me or os.path.basename(real) == "go_ahead.json" or any(
            real == g or real.startswith(g + os.sep) for g in guarded)
    command = tool_input.get("command")
    if isinstance(command, str):
        text = re.sub(r"[\\'\"]", "", command)
    elif tool.startswith("mcp__"):
        text = json.dumps(tool_input)
    else:
        return False
    names = [os.path.basename(state_dir()), state_dir(), "go_ahead.py", "go_ahead.json"]
    return any(n in text for n in names)


def decide(data, config):
    """Return (decision, reason), or None to stay out of the way."""
    tool = str(data.get("tool_name", ""))
    tool_input = data.get("tool_input") or {}
    if tampers(tool, tool_input):
        return "deny", "go-ahead guard: only the human may change the guard or its approval state."
    command = tool_input.get("command")
    if tool in ("Bash", "Monitor") and isinstance(command, str) and len(command) > MAX_COMMAND:
        return "deny", "go-ahead guard: a command over %d characters is not checked." % MAX_COMMAND
    if tool in ("Bash", "Monitor") and isinstance(command, str):
        action = outbound_bash(command, config)
    else:
        action = outbound_tool(tool, config)
    if not action:
        return None
    if data.get("permission_mode") == "bypassPermissions":
        return "deny", ("go-ahead guard: %s is blocked in bypassPermissions mode, because a dialog "
                        "is not guaranteed to appear there." % action)
    if data.get("agent_id") and not config["allow_in_subagents"]:
        return "deny", "go-ahead guard: subagents may not do %s. Hand it back to the main session." % action
    if approved(data):
        return "ask", "go-ahead guard: you said go ahead. Confirm %s." % action
    return "deny", ("go-ahead guard: %s needs the human's go-ahead. Show exactly what you would send "
                    "and where, then stop and wait. Do not reshape the command." % action)


def main():
    data = json.load(sys.stdin)
    event = data.get("hook_event_name")
    if event == "Stop":
        clear(state_file(data.get("session_id")))
        return
    config = load_config()
    if event == "UserPromptSubmit":
        record(data, config)
        return
    result = decide(data, config)
    if result:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": result[0],
            "permissionDecisionReason": result[1]}}))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # fail closed
        sys.stderr.write("go-ahead guard failed (%s), so this is blocked\n" % type(error).__name__)
        sys.exit(2)
