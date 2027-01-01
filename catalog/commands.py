"""Command, Docker and HTTP detectors: without network access.

They build the text of a command from what an admin entered, and read what the server printed. What
the server printed is untrusted: it never goes back into a command.
"""

import json
import posixpath
import re
import shlex
from collections import Counter
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from urllib.parse import urlsplit

from .detection import Found, State, absent, present, unknown
from .expressions import search

COMMAND_SECONDS = 15
SEARCHED_LENGTH = 10_000
DEFAULT_PATTERN = r"\d+(?:\.\d+)+"
# A tag also names what the image is made of: `php8.3-apache` and `stable-alpine3.20` say nothing
# about the software. Its own version comes first, at most after a word that names no other one.
TAG_PATTERN = (
    r"^(?:(?:version|release|slim|community|enterprise|server|ce|ee|lts)[-_])?v?(\d+(?:\.\d+)+)"
)
_VERSION_LABEL = '{{index .Config.Labels "org.opencontainers.image.version"}}'

# Exit status 125 tells a missing `timeout` from a missing command. System directories are added
# because they are not in the PATH of an SSH command, where a service would then look absent.
_WRAPPER = (
    "command -v timeout >/dev/null 2>&1 || exit 125; "
    "PATH=$PATH:/usr/local/bin:/usr/local/sbin:/usr/sbin:/sbin:/snap/bin LC_ALL=C; "
    "export PATH LC_ALL; "
    f'exec timeout -k 2 {COMMAND_SECONDS} sh -c "$1" </dev/null'
)


def limited(command):
    """Stop the command, on the server itself, if it lasts too long."""
    return shlex.join(["sh", "-c", _WRAPPER, "sh", command])


def _failure(output):
    """Reasons that make any output unusable, whatever the detector."""
    if output.timed_out or output.exit_status in (124, 137):
        return unknown(f"Stopped after {COMMAND_SECONDS} seconds.")
    if output.exit_status == 125 and not output.text and not output.errors:
        return unknown("The timeout command is not available on this server.")
    if output.exit_status == -1 and not output.is_truncated:
        return unknown("The command was interrupted.")
    return None


def find_version(pattern, text):
    """First group of the pattern, or everything it matches. None if it does not match.

    Raise SearchFailed when it takes too much time: the result is then unknown.
    """
    match = search(pattern or DEFAULT_PATTERN, text[:SEARCHED_LENGTH])
    if not match:
        return None
    whole, *groups = match
    version = next(filter(None, groups), whole).strip()
    return version if version and version.isprintable() and len(version) <= 100 else None


# Command


# Folders shared by many programs. Any other one belongs to a software: when it is still there, a
# file that is not found has perhaps only moved.
_SHARED_FOLDER = re.compile(
    r"/|/(usr/|usr/local/)?(s?bin|lib(32|64|exec)?|share|etc|opt|src|games)|/usr|/usr/local"
    r"|/etc/([^/]+\.d|default|sysconfig)|/((usr/)?lib|etc)/systemd(/system|/user)?"
    r"|/usr/share/(java|doc|php|perl5|nodejs)"
    r"|/usr/(local/)?lib(64)?/(jvm|ruby|php|perl5?|node_modules|[\w-]+-linux-gnu\w*)"
    r"|/usr/(local/)?lib(64)?/python[\d.]*(/(dist|site)-packages)?"
    r"|/(srv|var|home|run|tmp|root|snap|snap/bin)|/var/(lib|www|opt|log|cache|run)"
)
_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=.*", re.ASCII | re.DOTALL)
_MISSING = "missing"
_ANSWER = f"then echo existing; else echo {_MISSING}; fi"
# `command -v` ignores a link whose target was removed, and a file that cannot be run.
_EXISTS = """
exists() {
  [ -e "$1" ] || [ -L "$1" ]
}
is_closed() {
  if [ -d "$1" ]; then ! [ -x "$1" ]; else [ -L "$1" ]; fi
}
is_known() {
  case $1 in */*) exists "$1"; return ;; esac
  command -v "$1" >/dev/null 2>&1 && return
  set -f; IFS=:
  for folder in $PATH; do
    if exists "$folder/$1" || is_closed "$folder"; then return; fi
  done
  return 1
}
"""


def _words(command):
    """Words of a command that only runs one program, or []."""
    if re.search(r"[`\n]|\$\(", command):
        return []
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split, lexer.commenters = True, ""
    try:
        words = list(lexer)
    except ValueError:
        return []
    if any(word and set(word) <= set("();<>|&") for word in words):
        return []  # even between quotes: a doubt
    while words and _ASSIGNMENT.fullmatch(words[0]):
        if words.pop(0).startswith("PATH="):
            return []  # it was looked for somewhere else
    return words


# Words that say nothing about where a software is.
_NEUTRAL = {"version", "info", "status", "help", "about"}
# The only other options accepted before a word that is not known: `-m`, `-c`, `-e` or `-r` name a
# module or contain code, alone, with other letters or with their value.
_PLAIN_OPTION = re.compile(
    r"-([^\W\dcemr_]|version|help|jar)|--(?!(eval|exec|module|print|run)\b)[\w-]+"
)
_PATH = re.compile(r"/[\w./+@:-]*", re.ASCII)
_NAME = re.compile(r"[\w.+@][\w.+@:-]*", re.ASCII)


def _is_package_query(words):
    """No answer from the database of the packages is an answer."""
    return words[:2] == ["rpm", "-qa"]


def subjects_of(command):
    """What must all be missing to say that the software is absent. Empty when it is not certain.

    The program, and the files given to it: `java -jar /opt/tool/tool.jar` is not java.
    """
    words = _words(command)
    if _is_package_query(words):
        return ["rpm"]
    is_cat = words[:1] == ["cat"]
    if is_cat and len(words) != 2:
        return []
    found = [] if is_cat else words[:1]
    if not is_cat and not (found and (_NAME.fullmatch(found[0]) or _PATH.fullmatch(found[0]))):
        return []
    for word in words[1:]:
        if word.startswith("-"):
            option, _, word = word.partition("=")
            if not (_PLAIN_OPTION.fullmatch(option) or re.fullmatch(r"-D[\w.]+", option)):
                return []
            if not word:
                continue
        if "/" in word:
            found.append(word)
        elif word not in _NEUTRAL:
            return []
    return found if all(_PATH.fullmatch(item) for item in found if "/" in item) else []


def looks_missing(output, command):
    """Does the shell, or `cat`, say that it did not find something? Not which one."""
    lines = output.errors.strip().splitlines()
    # What sudo does not find can be installed: it only looks in its own folders. And without sudo,
    # nothing is known about what it had to run.
    if any(re.search(r"(^|[\s:'‘])sudo['’]?: ", line) for line in lines):
        return False
    if _failure(output) or output.text.strip() or not lines or "shared librar" in output.errors:
        return False  # an installed program whose library is missing also ends with 127
    if _words(command)[:1] == ["cat"]:
        ending = "No such file or directory"
        return output.exit_status != 0 and all(line.endswith(ending) for line in lines)
    return output.exit_status == 127


def exists_command(subjects):
    """Ask if one of them exists: an installed program can say "not found" about another one."""
    tests = [f"is_known {shlex.quote(subject)}" for subject in subjects]
    for subject in subjects:
        # `/opt/tool/current/bin`: every folder of the software, whose links can be broken.
        folder, is_shared = posixpath.dirname(re.sub("/+", "/", subject)), False
        while folder not in ("", "/"):
            is_shared = is_shared or bool(_SHARED_FOLDER.fullmatch(folder))
            # Nobody knows what is in a folder that cannot be opened, even a shared one.
            tests.append(f"{'is_closed' if is_shared else 'exists'} {shlex.quote(folder)}")
            folder = posixpath.dirname(folder)
    return limited(f"{_EXISTS}if {' || '.join(tests)}; {_ANSWER}")


_CONDITION = re.compile(
    r"(?P<system>\. /[\w./-]*os-release && )?if\s(?P<test>.+?)\s*[;\n]\s*then\s.*[;\n]\s*fi",
    re.DOTALL,
)
# In `tool8>/dev/null`, 8 is the end of the name.
_THROWN_AWAY = re.compile(r"\s*((?<!\S)\d)?(>>?\s*/dev/null|>&\d|&>\s*/dev/null)")
_VALUE = r"""\[ "?\$(ID|NAME|\{ID\}|\{NAME\})"? !?= ("[\w .-]+"|'[\w .-]+'|[\w.-]+) \]"""
_IS_SYSTEM = re.compile(rf"{_VALUE}( && {_VALUE})*", re.ASCII)


def condition_command(command):
    """Without any output, ask if what `if …; then …; fi` looks for exists, or None.

    Its condition is not enough: it is false for a broken link, or a folder that cannot be opened.
    """
    words = Counter(re.findall(r"\w+", command))
    match = _CONDITION.fullmatch(command.strip())
    if not match or any(words[word] != 1 for word in ("if", "then", "fi")):
        return None
    if words["elif"] or words["else"]:
        return None
    test = match["test"].strip()
    if match["system"] and _IS_SYSTEM.fullmatch(test):
        names = {name for name in ("ID", "NAME") if re.search(rf"\$\{{?{name}\b", test)}
        # Without its value, nothing says which system it is.
        unnamed = "".join(f'[ -z "${name}" ] || ' for name in sorted(names))
        start = f"unset ID NAME; {match['system']}"
        return limited(f"{start}if {unnamed}{{ {test}; }}\n{_ANSWER}")
    try:
        words = shlex.split(_THROWN_AWAY.sub("", test))
    except ValueError:
        return None
    match words:
        case ["command", "-v", subject] | ["[", "-e" | "-f" | "-r" | "-s" | "-x", subject, "]"]:
            pass
        case ["test", "-e" | "-f" | "-r" | "-s" | "-x", subject]:
            pass
        case _:
            return None
    is_plain = _PATH.fullmatch(subject) or (words[0] == "command" and _NAME.fullmatch(subject))
    return exists_command([subject]) if is_plain else None


# Presence, for a command that throws its errors away


# Only simple forms are read: programs with their options, joined by an operator, then filters. For
# any other one, nobody knows what it looks for, and the software is never set aside.
_NOT_SIMPLE = re.compile(r"[$`(){}<>~\\\n]")
_LANGUAGE = re.compile(r"(LANG|LC_[A-Z]+)=[\w.-]*")
# Accepted after `|`. None of these forms can read a file or run a program.
_FILTERS = {
    "head": r"-n|-?\d+|-n\d+",
    "tail": r"-n|-?\d+|-n\d+",
    "cut": r"-[dfc].+",
    "sort": r"-[Vrnu]+",
}
_GREP_OPTION = re.compile(r"-[EFPivwxom\d]+")


def _is_filter(words):
    name, *others = words
    if name == "tr":
        return True
    if name == "grep":  # a second word would be a file
        others = [word for word in others if not _GREP_OPTION.fullmatch(word)]
        return len(others) == 1 and not others[0].startswith("-")  # `-f` reads a file
    return name in _FILTERS and all(re.fullmatch(_FILTERS[name], word) for word in others)


def presence_command(command):
    """Ask if anything that a silent command looks for exists. None when nobody can tell.

    Never enough to say "absent": it only tells a doubt with a clue from one without any.
    """
    command = _THROWN_AWAY.sub(" ", command)
    if _NOT_SIMPLE.search(command):
        return None
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split, lexer.commenters = True, ""
    try:
        words = list(lexer)
    except ValueError:
        return None
    parts, subjects = [("", [])], []
    for word in words:
        if word and set(word) <= set(";|&"):
            if word not in (";", "|", "||", "&&"):
                return None
            parts.append((word, []))
        else:
            parts[-1][1].append(word)
    for operator, part in parts:
        while part and _LANGUAGE.fullmatch(part[0]):
            part = part[1:]
        if not part or part == ["true"] or (operator == "|" and _is_filter(part)):
            continue
        # Any other variable can say where the software is, and `/a:/b` is two places.
        if _ASSIGNMENT.fullmatch(part[0]):
            return None
        found = subjects_of(shlex.join(part))
        if not found or any(":" in subject for subject in found):
            return None
        subjects += found
    return exists_command(list(dict.fromkeys(subjects))) if subjects else None


def question(output, command):
    """The command that decides if the software is absent, or None when nothing suggests it."""
    if looks_missing(output, command):
        subjects = subjects_of(command)
        return exists_command(subjects) if subjects else None
    return condition_command(command) if _is_silent(output) else None


def _is_silent(output):
    """Only a success: a silent failure says nothing about the software."""
    text = output.text.strip() or output.errors.strip()
    return output.exit_status == 0 and not text and not _failure(output)


def is_missing(output):
    """Read the answer to `question`. Anything else than a clear one is a "no"."""
    return output.exit_status == 0 and output.text.strip() == _MISSING


def read_command(output, command, pattern, missing=False):
    """`missing`: is_missing, for the answer to `question`."""
    if failure := _failure(output):
        return failure
    if missing and looks_missing(output, command):
        return absent("Command or file not found.")
    if _is_silent(output):
        if missing or _is_package_query(_words(command)):
            return absent("Empty output.")
        return unknown("Nothing was answered: the software may be broken.", "mute")
    version = find_version(pattern, output.text)
    if version is None and output.exit_status == 0:
        version = find_version(pattern, output.errors)  # where some programs print their version
    if version:
        return present(Found(command, version, version))
    if looks_missing(output, command):
        return unknown("Something is missing: the software may be broken, or was moved.")
    if output.exit_status != 0:
        # Not found, and its error was thrown away: `tool --version 2>/dev/null`.
        is_mute = output.exit_status == 127 and not (output.text.strip() or output.errors.strip())
        reason = f"The command failed with status {output.exit_status}."
        return unknown(reason, "mute" if is_mute else "")
    return unknown("No version was found in the output.")


# Docker


@dataclass(frozen=True)
class Container:
    id: str
    repository: str  # empty when the image has no name
    tag: str
    label: str
    image: str = ""  # the one that it was made from: a tag can be given to another one since


# Without Docker, sudo answers as it does for a refusal, or for a folder that it does not know: the
# absence is decided apart.
_NO_DOCKER = "no docker command"


# The only thing that sudo has to allow: deploy/lifecycleguard-containers, once it is installed on
# the server. It accepts no argument, and only prints what is read here.
SCRIPT = "/usr/local/sbin/lifecycleguard-containers"
_FIRST_LINE, _LAST_LINE = "lifecycleguard-containers 1", "end"
_SCRIPT_HAS_NO_DOCKER = 3


def list_containers_command(use_sudo, every=False):
    """The running containers, or `every` one. With sudo, a single answer has both."""
    if use_sudo:
        # Only the script can say that Docker is missing, and only if the account sees none either.
        return limited(
            f"{_EXISTS}sudo -n {SCRIPT}; status=$?; "
            f"[ $status -ne {_SCRIPT_HAS_NO_DOCKER} ] || is_known docker || "
            f"{{ echo '{_NO_DOCKER}' >&2; status=127; }}; exit $status"
        )
    option = "-aq" if every else "-q"
    format_ = '{{"\\t"}}'.join(["{{.Id}}", "{{.Config.Image}}", _VERSION_LABEL, "{{.Image}}"])
    # Container identifiers stay in a variable of the server.
    return limited(
        f"{_EXISTS}ids=$(docker ps {option} --no-trunc) || {{ status=$?; is_known docker || "
        f"{{ echo '{_NO_DOCKER}' >&2; status=127; }}; exit $status; }}; "
        f'[ -z "$ids" ] || docker inspect --format {shlex.quote(format_)} $ids'
    )


def split_image(image):
    """`host:5000/team/app:1.2@sha256:…` is (`host:5000/team/app`, `1.2`)."""
    name = image.partition("@")[0]
    repository, colon, tag = name.rpartition(":")
    if not colon or "/" in tag:
        repository, tag = name, ""
    if repository == "sha256" or re.fullmatch(r"[0-9a-f]{12,64}", repository):
        return "", ""
    return repository, tag


def _read_script(output, every):
    """The answer of the script, read strictly: any doubt is unknown."""
    if output.exit_status == 127 and output.errors.strip().endswith(_NO_DOCKER):
        return absent("Docker is not installed.")
    if output.exit_status in (_SCRIPT_HAS_NO_DOCKER, 5):
        return unknown("Docker is not where the script of the containers looks for it.")
    if output.exit_status in (2, 4):
        return unknown("Docker is installed, but its containers could not be listed.")
    if output.exit_status not in (0, 1, 126, 127):  # such as a signal
        return unknown(f"The command failed with status {output.exit_status}.")
    if output.exit_status != 0:
        return unknown("The script of the containers is not installed, or sudo does not allow it.")
    lines = output.text.removesuffix("\n").split("\n")
    if output.is_truncated or len(lines) < 2 or (lines[0], lines[-1]) != (_FIRST_LINE, _LAST_LINE):
        return unknown("The list of containers is not usable.")
    containers = []
    for line in lines[1:-1]:
        try:
            id_, image, label, image_id, running = line.split("\t")
            image, label = json.loads(image), json.loads(label)
            label = "" if label is None else label  # the image has no such label
        except (ValueError, RecursionError):
            return unknown("The list of containers is not usable.")
        is_valid = re.fullmatch(r"[0-9a-f]{64}", id_) and running in ("true", "false")
        if not is_valid or not isinstance(image, str) or not isinstance(label, str):
            return unknown("The list of containers is not usable.")
        if every or running == "true":
            containers.append(Container(id_, *split_image(image), label, image_id))
    return containers


def read_containers(output, use_sudo=False, every=False):
    """Return the list of containers, or a Detection that applies to every image."""
    if failure := _failure(output):
        return failure
    if use_sudo:
        return _read_script(output, every)
    if output.exit_status != 0 or output.is_truncated:
        if output.exit_status == 127 and output.errors.strip().endswith(_NO_DOCKER):
            return absent("Docker is not installed.")
        return unknown("Docker is installed, but its containers could not be listed.")
    containers = []
    for line in output.text.splitlines():
        fields = line.split("\t")
        if len(fields) != 4 or not re.fullmatch(r"[0-9a-f]{64}", fields[0]):
            return unknown("The list of containers is not usable.")
        label = "" if fields[2] == "<no value>" else fields[2]
        containers.append(Container(fields[0], *split_image(fields[1]), label, fields[3]))
    return containers


def image_matches(repository, pattern):
    """`n8n` matches `n8n`, `n8nio/n8n` and `docker.example.com/n8nio/n8n`."""
    return fnmatchcase(repository, pattern) or fnmatchcase(repository, f"*/{pattern}")


def describe_images(containers, pattern):
    """The images that match, or else all of them, for a person who tries a detector."""
    if not isinstance(containers, list):
        return ""
    rows = [row for row in containers if image_matches(row.repository, pattern)] or containers
    return "\n".join(sorted({f"{row.repository}:{row.tag} {row.label}".strip() for row in rows}))


def container_version(container, pattern):
    """Version given by the tag, then by the label. None if neither is precise enough."""
    return find_version(pattern or TAG_PATTERN, container.tag) or find_version(
        pattern, container.label
    )


def needs_command(containers, image_pattern, pattern):
    matching = (c for c in containers if image_matches(c.repository, image_pattern))
    return any(container_version(container, pattern) is None for container in matching)


def _single_number(container, pattern):
    """`16-alpine` is version 16, when nothing better is known."""
    return None if pattern else find_version(r"^v?(\d+)(?=$|-)", container.tag)


def container_command(image_pattern, command, use_sudo):
    """Run a command in each container of an image, and print its identifier first.

    The server itself passes the identifiers from one docker command to the other.
    """
    names = [f"{prefix}{image_pattern}{end}" for prefix in ("", "*/") for end in ("", ":*", "@*")]
    if use_sudo:  # the name is in JSON, between quotes
        docker, cases = "sudo -n docker", "|".join(rf"\"{name}\"" for name in names)
        listed = (
            f"tab=$(printf '\\t'); sudo -n {SCRIPT} | "
            'while IFS="$tab" read -r id image label number running; do '
            '[ "$running" = true ] || continue; '
        )
    else:
        docker, cases = "docker", "|".join(names)
        listed = (
            "docker ps -q --no-trunc | while read -r id; do "
            "image=$(docker inspect --format '{{.Config.Image}}' \"$id\") || continue; "
        )
    return limited(
        f'{listed}case "$image" in {cases}) '
        f'text=$({docker} exec "$id" {shlex.join(shlex.split(command))} 2>&1 </dev/null) && '
        f'printf "\\036%s\\n%s\\n" "$id" "$text";; esac; done'
    )


def read_container_command(output, pattern):
    """Return the version found in each container, by identifier."""
    if _failure(output) or output.is_truncated:
        return {}
    versions = {}
    for section in output.text.split("\x1e")[1:]:
        id_, _, text = section.partition("\n")
        if version := find_version(pattern, text):
            versions[id_] = version
    return versions


def _why_not_absent(containers, every, matching, image_pattern):
    """What the containers that do not run leave unknown, or ""."""
    if not isinstance(every, list):
        return (
            "The stopped containers could not be listed: docker ps -aq --no-trunc must be allowed."
        )
    running = {row.id for row in containers}
    images = {(row.repository, row.tag, row.image) for row in matching if row.image}
    for row in every:
        if row.id in running or (row.repository, row.tag, row.image) in images:
            continue
        if not row.repository:
            return "The image of a stopped container has no name."
        if image_matches(row.repository, image_pattern):
            return "A container of this image is stopped: its version is not read."
    return ""


def read_docker(containers, image_pattern, pattern, versions, every):
    """`versions` comes from read_container_command, for images whose name is not enough.

    `every`: read_containers, with those that are stopped.
    """
    matching = [c for c in containers if image_matches(c.repository, image_pattern)]
    why = _why_not_absent(containers, every, matching, image_pattern)
    if not matching:
        if any(not container.repository for container in containers):
            return unknown("The image of a running container has no name.")
        return unknown(why) if why else absent("No container uses this image.")
    found = []
    for container in matching:
        version = (
            container_version(container, pattern)
            or versions.get(container.id)
            or _single_number(container, pattern)
        )
        if not version:
            return unknown(f"No version was found for the image {container.repository}.")
        # `16-alpine` stays the same after an update: it cannot identify the version.
        full_version = container.tag if version in container.tag else version
        found.append(Found(container.repository, version, full_version))
    detection = present(*found)
    # What runs is kept, and nothing is closed: see collect.rules.outcome.
    return (
        replace(detection, state=State.UNKNOWN, reason=why)
        if why and detection.found
        else detection
    )


# HTTP


def http_command(url):
    # -k: a local service often has a certificate that does not match, and nothing secret is sent.
    options = "-sSik --proto =http,https --max-time 10 -w '\\n%{http_code}'"
    if _is_local(url):  # a proxy that refuses would say nothing about the service
        options += " --noproxy '*'"
    return limited(f"curl {options} -- {shlex.quote(url)}")


def _is_local(url):
    return urlsplit(url).hostname in ("localhost", "127.0.0.1", "::1")


def _is_refused(errors, url):
    """By the address itself: with a proxy, curl names the proxy."""
    host = re.escape(urlsplit(url).hostname or "")
    return re.search(rf"connect to \[?{host}\]?[ :].*\bConnection refused\b", errors, re.I)


def read_http(output, url, pattern):
    """Never "absent": a service that is stopped, or that answers something else, is installed."""
    if output.exit_status == 7:
        if _is_local(url) or _is_refused(output.errors, url):
            return unknown("Connection refused: the service may be stopped.", "refused")
        return unknown("The address could not be reached from this server.")
    if output.exit_status == 127 and "shared librar" in output.errors:
        return unknown("curl is installed on this server, but it does not work.")
    if output.exit_status == 127:
        return unknown("curl is not installed on this server.", "curl")
    if failure := _failure(output):
        return failure
    if output.exit_status != 0 or output.is_truncated:
        return unknown(f"curl failed with status {output.exit_status}.")
    response, _, code = output.text.rpartition("\n")
    if not re.fullmatch(r"[1-5]\d\d", code):
        return unknown("The response is not usable.")
    if code.startswith("5"):
        return unknown(f"The service answered with an error: {code}.")
    # The first line only has the version of the HTTP protocol.
    searched = response.partition("\n")[2].replace("\r", "")
    version = find_version(pattern, searched)
    if version:
        return present(Found(url, version, version))
    if code in ("401", "403", "429"):
        return unknown(f"The service refused the request: {code}.")
    if code.startswith("3"):
        return unknown(f"The service redirects to another address, which is not followed: {code}.")
    if code == "404":  # the page may have moved: this does not say who answers
        return unknown("The page was not found: 404.")
    if not code.startswith("2"):
        return unknown(f"The service answered with an error: {code}.")
    if len(searched) > SEARCHED_LENGTH:
        return unknown(f"No version in the first {SEARCHED_LENGTH} characters of the response.")
    return unknown("The response does not match the pattern.")


# What an admin can enter


def is_valid_pattern(pattern):
    try:
        re.compile(pattern)
    except (re.error, RecursionError, OverflowError):
        return False
    return True


def is_valid_container_command(command):
    try:
        return command.isprintable() and bool(shlex.split(command))
    except ValueError:  # a quote is not closed
        return False


def target_error(type_, target):
    """Return why a target is refused, or an empty string."""
    if type_ == "package" and not re.fullmatch(r"[\w*?\[][\w.+*?\[\]-]*", target, re.ASCII):
        return "This is not a package name."
    if type_ == "docker" and not re.fullmatch(r"[\w*?\[][\w./:*?\[\]-]*", target, re.ASCII):
        return "This is not an image name."
    if type_ == "docker" and ":" in target.rpartition("/")[2]:
        return "Enter the image without its tag."
    if type_ == "command" and not target.isprintable():
        return "Enter a command on a single line."
    if type_ == "http":
        try:
            parts = urlsplit(target)
            is_valid = parts.scheme in ("http", "https") and parts.hostname and parts.port != 0
        except ValueError:
            is_valid = False
        if not is_valid or not target.isascii() or not target.isprintable() or " " in target:
            return "This is not an HTTP address."
        if parts.username is not None:
            return "The address is visible to every user: it cannot contain a password."
    return ""
