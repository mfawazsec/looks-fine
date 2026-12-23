#!/usr/bin/env python3
"""Claude Code PreToolUse hook: cloud CLIs may read, not change.

Covers gcloud, gsutil, aws, az, kubectl, bq and terraform (tofu). It judges the commands the
shell text would start, not the text itself, and denies any verb it does not know. It also
denies a command whose program or script comes from a variable or another command.

This is a seat belt against mistakes, not a security boundary. A script run by path, an alias,
arguments fed through xargs, or a python subprocess all get past it. Use a read-only credential too.

It never answers "allow", so your normal permission rules still apply. It fails closed: if it
cannot work out what a command does, or crashes, it blocks (exit 2).
"""
import json
import re
import shlex
import sys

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

GUARDED = ("gcloud", "gsutil", "aws", "az", "kubectl", "oc", "bq", "terraform", "tofu")
# Programs that "kubectl exec" may start inside a pod.
POD_READS = {"cat", "ls", "head", "tail", "grep", "ps", "df", "du", "env", "printenv", "date", "echo",
             "wc", "id", "whoami", "uname", "hostname", "stat", "pwd", "true", "nslookup", "dig", "find"}

KUBECTL_VALUE_FLAGS = set(
    "-n --namespace --context --cluster --kubeconfig --user -s --server --token --as --as-group --as-uid "
    "--request-timeout -v --v --cache-dir --certificate-authority --client-certificate --client-key "
    "--as-user-extra --log-flush-frequency --kuberc --tls-server-name --profile --profile-output --username --password".split())
KUBECTL_READS = {"get", "describe", "logs", "top", "explain", "api-resources", "api-versions", "version",
                 "cluster-info", "wait", "diff", "events", "kustomize", "completion", "options", "help"}
KUBECTL_SUB_READS = {
    "auth": {"can-i", "whoami"}, "rollout": {"status", "history"}, "plugin": {"list"},
    "config": {"view", "get-contexts", "current-context", "get-clusters", "get-users"},
}

# gcloud: the first word that is a known verb decides.
READ_VERB = re.compile(r"(list|describe|read|show|get|query|search|tail|check|version|info|help)$|"
                       r"(list|describe|get|search|show|check|test-iam)-")
WRITE_VERB = re.compile(
    r"(create|delete|update|set|add|remove|patch|apply|deploy|start|stop|restart|reset|resize|enable|"
    r"disable|attach|detach|move|copy|cp|mv|rm|import|export|upload|download|submit|run|execute|invoke|"
    r"publish|ack|pull|seek|cancel|approve|reject|rollback|promote|migrate|failover|restore|backup|clone|"
    r"suspend|resume|purge|scale|upgrade|login|logout|activate|revoke|print-access-token|"
    r"print-identity-token|ssh|scp|connect|init|unset|install|uninstall|sign-blob|sign-jwt|undelete|"
    r"regenerate|renew|rotate|lock|unlock|register|unregister|assign|unassign|swap|sync|send|destroy|drain|"
    r"bind|unbind|abandon|recreate|replace|rename|reboot|terminate|kill|drop|clear|wipe|reimage|redeploy)$|"
    r"(create|delete|update|set|add|remove|patch|reset|start|stop|enable|disable|send|regenerate|destroy|"
    r"abandon|recreate|simulate|drain|replace)-")
GCLOUD_VALUE_FLAGS = set(
    "--project --format --filter --region --zone --account --configuration --limit --sort-by --verbosity "
    "--billing-project --impersonate-service-account --flags-file --page-size --location --cluster "
    "--instance --freshness --order".split())
AZ_VALUE_FLAGS = set("-g --resource-group -n --name -o --output --query --subscription".split())

AWS_VALUE_FLAGS = set("--profile --region --output --endpoint-url --query --cli-connect-timeout "
                      "--cli-read-timeout --ca-bundle --color".split())
AWS_READ = re.compile(r"(describe|get|list|head|batch-get|search|lookup|simulate|estimate|validate)-|"
                      r"(scan|query|ls|wait|help|tail|filter-log-events)$")

BQ_VALUE_FLAGS = set("--project_id --location --format --dataset_id --job_id --api --bigqueryrc "
                     "--quota_project_id --apilog --max_rows_per_request".split())
BQ_QUERY_VALUE_FLAGS = set("--parameter --max_rows -n --start_row --label --udf_resource "
                           "--external_table_definition --min_completion_ratio --max_statement_results".split())
SQL_WRITE = re.compile(r"\b(insert|update|delete|merge|drop|create|alter|truncate|grant|revoke|call|"
                       r"execute|export|load|begin)\b", re.I)

TERRAFORM_READS = {"plan", "validate", "show", "output", "providers", "version", "graph", "help", "metadata"}


def positionals(args, value_flags):
    out, i = [], 0
    while i < len(args):
        if args[i].startswith("-"):
            i += 2 if args[i] in value_flags else 1
        else:
            out.append(args[i])
            i += 1
    return out


def flag_values(args, name):
    values = []
    for i, arg in enumerate(args):
        if arg.startswith(name + "="):
            values.append(arg.split("=", 1)[1])
        elif arg == name:
            values.append(args[i + 1] if i + 1 < len(args) else "")
    return values


def check_kubectl(args, seg):
    rest = skip_flags(args, KUBECTL_VALUE_FLAGS)
    if not rest:
        return None
    verb, tail = rest[0], rest[1:]
    before = tail[:tail.index("--")] if "--" in tail else tail
    if "--help" in before or "-h" in before:
        return None
    if verb == "exec":
        if "--" not in tail:
            return "exec without '--' cannot be checked"
        inner = tail[tail.index("--") + 1:]
        return None if inner else "exec without a command"
    if verb in KUBECTL_READS:
        return None
    if verb in KUBECTL_SUB_READS:
        sub = positionals(tail, KUBECTL_VALUE_FLAGS)
        return None if not sub or sub[0] in KUBECTL_SUB_READS[verb] else "%s %s" % (verb, sub[0])
    dry = [a.split("=", 1)[1] if "=" in a else "" for a in before if a.split("=", 1)[0] == "--dry-run"]
    if dry and all(v in ("client", "server") for v in dry):
        return None
    return verb


def check_verbs(args, value_flags):
    """gcloud."""
    if any(a in ("--help", "-h") for a in args):
        return None
    # The verb comes before the first flag of the command itself. After that, a word such as the
    # "info" in "--secret info" is a value and must not pass for a read verb.
    words = []
    rest = skip_flags(args, value_flags)
    i = 0
    while i < len(rest):
        if rest[i] in value_flags:
            i += 2
            continue
        if rest[i].startswith("-"):
            if "=" not in rest[i]:
                break
        else:
            words.append(rest[i])
        i += 1
    if words[:1] in (["beta"], ["alpha"], ["preview"]):
        words = words[1:]
    if words[:1] in (["help"], ["version"], ["info"], ["topic"], ["find"]):
        return None
    if words[:1] in (["deploy"], ["run"]) and len(words) > 2:
        words = words[1:]  # "gcloud deploy" and "gcloud run" are also product names
    for word in words:
        if READ_VERB.match(word):
            return None
        if WRITE_VERB.match(word):
            return word
    return "unknown verb" if words or rest else None


def check_az(args, seg):
    words = positionals(args, AZ_VALUE_FLAGS)
    if words[:1] == ["rest"]:
        methods = [m.lower() for m in flag_values(args, "--method") + flag_values(args, "-m")]
        body = flag_values(args, "--body") + flag_values(args, "-b")
        return None if not body and all(m == "get" for m in methods) else "rest with a write method or body"
    if any(a in ("--help", "-h") for a in args) or words[:1] in (["version"], ["find"]):
        return None
    # az takes its arguments as flags, so the verb is the last word before the first one.
    # Group names such as "search" or "backup" would fool a first-verb rule.
    path = []
    for word in skip_flags(args, AZ_VALUE_FLAGS):
        if word.startswith("-"):
            break
        path.append(word)
    if not path:
        return None
    return None if READ_VERB.match(path[-1]) else path[-1]


def check_aws(args, seg):
    words = positionals(args, AWS_VALUE_FLAGS)
    if not words or words[-1] == "help" or "--help" in args:
        return None
    if words[0] == "configure":
        return None if words[1:2] in (["list"], ["get"], ["list-profiles"]) else "configure"
    if len(words) < 2:
        return "unknown operation" if words[0] not in ("help",) else None
    return None if AWS_READ.match(words[1]) else "%s %s" % (words[0], words[1])


def check_gsutil(args, seg):
    words = positionals(args, {"-o", "-h", "-u", "-i"})
    reads = {"ls", "cat", "du", "stat", "version", "help", "hash"}
    return None if not words or words[0] in reads else words[0]


def sql_writes(sql):
    if '"""' in sql or "'''" in sql or "\\" in sql and re.search(r"(?<![A-Za-z0-9_])([rR][bB]?|[bB][rR])['\"]", sql):
        return "a triple-quoted or raw string"
    stripped = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`[^`]*`|--[^\n]*|#[^\n]*|/\*.*?\*/",
                      " ", sql, flags=re.S)
    if re.search(r"['\"`]", stripped):
        return "an unclear quote"
    found = SQL_WRITE.search(stripped)
    return found.group(1).lower() if found else None


def check_bq(args, seg):
    args = ["-" + a if re.match(r"-[a-z_]{2,}(=|$)", a) else a for a in args]  # "-replace" is "--replace"
    if any(a.split("=")[0] == "--flagfile" for a in args):
        return "query with --flagfile"
    rest = skip_flags(args, BQ_VALUE_FLAGS)
    if not rest or "--help" in args:
        return None
    verb, tail = rest[0], rest[1:]
    if verb in ("ls", "show", "head", "version", "help", "get-iam-policy", "wait"):
        return None
    if verb != "query":
        return verb
    if any(a in ("--dry_run", "--dry_run=true") for a in args) and not any(
            a in ("--nodry_run", "--dry_run=false") for a in args):
        return None
    for flag in ("--destination_table", "--schedule", "--append_table", "--replace", "--destination_schema"):
        if any(a == flag or a.startswith(flag + "=") for a in args):
            return "query with " + flag
    sql = positionals(tail, BQ_QUERY_VALUE_FLAGS | BQ_VALUE_FLAGS) + seg["stdin"]
    if not sql:
        return "query whose SQL is not on the command line"
    if any(part.startswith("$") for part in sql):
        return "query whose SQL comes from a variable or another command"
    found = sql_writes(" ".join(sql))
    return "query with " + found.upper() if found else None


def check_terraform(args, seg):
    rest = skip_flags(args, set())
    if not rest or "-help" in args or "--help" in args:
        return None
    verb, tail = rest[0], rest[1:]
    if verb in TERRAFORM_READS:
        return None
    if verb == "fmt":
        return None if "-check" in tail or "-write=false" in tail else "fmt without -check"
    if verb == "init":
        bad = [a for a in tail if a.lstrip("-").split("=")[0] in ("migrate-state", "force-copy", "reconfigure")]
        return "init " + bad[0] if bad else None
    if verb in ("state", "workspace"):
        sub = skip_flags(tail, set())[:1]
        reads = {"list", "show", "pull"} if verb == "state" else {"list", "show", "select"}
        return None if not sub or sub[0] in reads else "%s %s" % (verb, sub[0])
    return verb


CHECKS = {"kubectl": check_kubectl, "oc": check_kubectl, "gcloud": lambda a, s: check_verbs(a, GCLOUD_VALUE_FLAGS),
          "az": check_az, "aws": check_aws, "gsutil": check_gsutil, "bq": check_bq,
          "terraform": check_terraform, "tofu": check_terraform}


def safe_word(word):
    return re.sub(r"[^\w .=-]", "?", word)[:40]


def unknown_program(word):
    """True if a variable or another command supplies the program name, so nobody can know it."""
    name = re.sub(r"\$\{[^{}]*\}", "$V", word).rsplit("/", 1)[-1]  # "$HOME/bin/tool" is still "tool"
    return re.search(r"\$[\w{(@*#?!$-]", name) is not None


def pod_reason(name, seg):
    """Why this command inside a pod could change it, or None."""
    for op, target in seg["redirects"]:
        if ">" in op and target != "/dev/null" and not (op == ">&" and re.match(r"\d$|-$", target)):
            return "kubectl exec writes a file with a redirect"
    args = seg["argv"][1:]
    if name == "find" and any(a in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls") or
                              a.startswith("-fprint") for a in args):
        return "kubectl exec runs find with an action"
    if name == "date" and any(re.match(r"--set|-[a-zA-Z]*s|\d", a) for a in args):
        return "kubectl exec sets the date"
    if name == "hostname" and any(not re.match(r"-[aAdfiIsy]+$|--(fqdn|short|domain|ip-address)", a) for a in args):
        return "kubectl exec sets the host name"
    return None


def judge(command):
    """Return the reason to deny this shell command, or None."""
    if len(command) > MAX_COMMAND:
        return "a command over %d characters is not checked" % MAX_COMMAND
    try:
        return reason(command)
    except (ValueError, RecursionError):
        return "could not parse the command (unterminated or unclear quote, heredoc or block)"


def reason(command):
    for seg in commands(command):
        if seg.get("opaque_shell") and seg["piped"]:
            return "a shell reads its script from a pipe, so it cannot be checked"
        name = seg["argv"][0].rsplit("/", 1)[-1].lower() if seg["argv"] else ""
        if seg["pod"]:
            why = pod_reason(name, seg)
            if why:
                return why
        if not seg["argv"]:
            continue
        if not seg.get("data") and unknown_program(seg["argv"][0]):
            return "what runs comes from a variable or another command, so it cannot be checked"
        if not seg.get("data") and not seg.get("pattern") and odd_program(seg["argv"][0]):
            return "braces or a glob decide what runs, so it cannot be checked"
        if seg["pod"] and name not in GUARDED and name not in POD_READS:
            if name not in SHELLS or seg.get("opaque_shell"):
                return "kubectl exec runs '%s', which is not a known read" % safe_word(name)
        if name in CHECKS:
            why = CHECKS[name](seg["argv"][1:], seg)
            if why:
                return "%s %s is not a known read" % (name, safe_word(why))
        elif not seg.get("data"):
            for found in carried(seg["argv"], GUARDED):
                return "%s is handed to '%s', which this guard does not know" % (
                    safe_word(found[0].rsplit("/", 1)[-1].lower()), safe_word(name))
    return None


def main():
    data = json.load(sys.stdin)
    command = (data.get("tool_input") or {}).get("command")
    if not isinstance(command, str):
        return
    why = judge(command)
    if why:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": "read-only cloud guard: %s. Ask the human to run it, or "
                                        "use a read command. Do not reshape it to get past this." % why}}))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # fail closed
        sys.stderr.write("read-only cloud guard failed (%s), so the call is blocked\n" % type(error).__name__)
        sys.exit(2)
