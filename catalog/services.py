"""Run detectors on a server."""

from dataclasses import dataclass, replace
from functools import cached_property

from audit.log import record
from inventory import ssh
from inventory.models import CONNECTION_HELP
from inventory.services import ssh_target
from inventory.ssh import ConnectionFailed

from . import commands, kernel, origins, packages, pins
from .detection import Detection, State, absent, combine, present, unknown
from .expressions import SearchFailed
from .models import Detector

TRIAL_TIMEOUT = 45
MAX_OUTPUT = 200_000
MAX_SHOWN = 1000  # characters of what a server answered
# Functions of other applications: preview(component, detectors, server, trial, contains), see
# collect.trial.
PREVIEWS = []


@dataclass(frozen=True)
class Trial:
    state: State
    results: list  # (detector, Detection)
    system: str = ""
    release: str = ""
    texts: list = ()  # for each detector, what the server answered when no version was read

    @property
    def rows(self):
        return [(*result, text) for result, text in zip(self.results, self.texts, strict=True)]


class Probe:
    """Detections on one server. The lists of packages and containers are read only once.

    `package_names` are the names whose origin is asked for, as written in the detectors.
    """

    # Text of the last answer that a detector read, for a trial.
    last_answer = ""

    def __init__(self, session, docker_uses_sudo=False, package_names=()):
        self.session = session
        self.docker_uses_sudo = docker_uses_sudo
        self.package_names = package_names

    def detect(self, detector):
        methods = {
            Detector.Type.PACKAGE: self._detect_package,
            Detector.Type.COMMAND: self._detect_command,
            Detector.Type.DOCKER: self._detect_image,
            Detector.Type.HTTP: self._detect_http,
        }
        try:
            return methods[detector.type](detector)
        except SearchFailed as error:
            return unknown(str(error))

    def _run(self, command):
        # The server stops the command first; this limit is for one that cannot be stopped.
        return self.session.run(command, seconds=commands.COMMAND_SECONDS + 5, limit=MAX_OUTPUT)

    @cached_property
    def _os_release(self):
        output = self.session.run(packages.OS_RELEASE_COMMAND)
        return packages.parse_os_release(output.text) if output.exit_status == 0 else {}

    @property
    def system(self):
        return self._os_release.get("PRETTY_NAME", "")

    @property
    def release(self):
        return packages.release_of(self._os_release)

    @cached_property
    def _packages(self):
        """List of installed packages, or a Detection that applies to every package."""
        manager = packages.package_manager(self._os_release)
        if manager is None:
            name = self.system or "unidentified"
            return unknown(f"Packages cannot be read on this system: {name}.")
        output = self.session.run(packages.LIST_COMMANDS[manager])
        if output.exit_status != 0 or output.is_truncated:
            return unknown(f"The list of packages could not be read with {manager}.")
        try:
            found = packages.PARSERS[manager](output.text)
        except ValueError as error:
            return unknown(f"The list printed by {manager} is not usable: {error}.")
        providers = self._providers(manager) if self.package_names else {}
        return [self._with_provider(package, manager, providers) for package in found]

    def pins(self):
        """(pins, why they are not known). None without a reason: this system has no APT."""
        manager = packages.package_manager(self._os_release)
        if manager != "dpkg":
            return None, "" if manager else "The system is not known: it may use APT."
        try:
            output = self._run(commands.limited(pins.COMMAND))
        except ConnectionFailed:  # the versions were already read: they are kept
            return None, "The connection ended before they were read."
        if output.exit_status != 0 or output.is_truncated or output.timed_out:
            return None, "The files of the pins could not be read."
        try:
            return pins.parse(output.text), ""
        except ValueError as error:
            return None, f"The files of the pins are not understood: {error}."

    def _providers(self, manager):
        """Origin of the packages. A failure leaves it unknown, and the versions remain valid."""
        asked = [origins.RPM_VENDORS]
        if manager == "dpkg":
            asked = [
                origins.APT_SOURCES,
                origins.apt_command(list(dict.fromkeys([*self.package_names, *kernel.PACKAGES]))),
            ]
        texts = []
        for command in asked:
            output = self._run(commands.limited(command))
            if output.exit_status != 0 or output.is_truncated or output.timed_out:
                return {}
            texts.append(output.text)
        read = origins.apt_providers if manager == "dpkg" else origins.rpm_providers
        try:
            return read(*texts, self._os_release)
        except ValueError:
            return {}

    @staticmethod
    def _with_provider(package, manager, providers):
        key = origins.rpm_key(package) if manager == "rpm" else (package.name, package.full_version)
        provider, repository = providers.get(key, origins.UNCERTAIN)
        return replace(package, provider=provider, repository=repository)

    def _detect_package(self, detector):
        if isinstance(self._packages, Detection):
            return self._packages
        found = packages.matching(self._packages, detector.target)
        own = [package for package in found if not packages.is_other(package)]
        if found and not own:
            return unknown("Another software has this package name: look at it on the server.")
        return present(*own) if own else absent("No package matches.")

    def _detect_command(self, detector):
        output = self._run(commands.limited(detector.target))
        self.last_answer = shown(output)
        question = commands.question(output, detector.target)
        missing = question is not None and commands.is_missing(self._run(question))
        detection = commands.read_command(output, detector.target, detector.pattern, missing)
        if detection.cause == "mute":
            return replace(detection, has_clue=question is not None or self._has_clue(detector))
        if detection.found and self.package_names and kernel.is_kernel_command(detector.target):
            found = [kernel.link(item, self._kernel) for item in detection.found]
            return replace(detection, found=tuple(found))
        return detection

    def _has_clue(self, detector):
        """Only a clear answer says that nothing was found."""
        asked = commands.presence_command(detector.target)
        return asked is None or not commands.is_missing(self._run(asked))

    @property
    def is_reliable(self):
        """Could the system and its packages be read? Else, this server does not answer as usual."""
        return not isinstance(self._packages, Detection)

    @cached_property
    def _kernel(self):
        """Package of the running kernel, or None."""
        if isinstance(self._packages, Detection):
            return None
        output = self._run(commands.limited(kernel.COMMAND))
        if output.exit_status != 0 or output.is_truncated or output.timed_out:
            return None
        manager = packages.package_manager(self._os_release)
        return kernel.running_package(output.text, self._packages, manager)

    @cached_property
    def _containers(self):
        output = self._run(commands.list_containers_command(self.docker_uses_sudo))
        self._containers_answer = output
        return commands.read_containers(output, self.docker_uses_sudo)

    @cached_property
    def _every_container(self):
        if self.docker_uses_sudo:  # the same answer
            return commands.read_containers(self._containers_answer, True, every=True)
        return commands.read_containers(self._run(commands.list_containers_command(False, True)))

    def _detect_image(self, detector):
        if isinstance(self._containers, Detection):
            self.last_answer = shown(self._containers_answer)
            return self._containers
        image, pattern = detector.target, detector.pattern
        self.last_answer = clean(commands.describe_images(self._containers, image))
        versions = {}
        needs_command = commands.needs_command(self._containers, image, pattern)
        if detector.container_command and needs_command:
            command = commands.container_command(
                image, detector.container_command, self.docker_uses_sudo
            )
            output = self._run(command)
            self.last_answer = clean(f"{self.last_answer}\n{shown(output)}")
            versions = commands.read_container_command(output, pattern)
        every = self._every_container
        return commands.read_docker(self._containers, image, pattern, versions, every)

    def _detect_http(self, detector):
        output = self._run(commands.http_command(detector.target))
        self.last_answer = shown(output)
        return commands.read_http(output, detector.target, detector.pattern)


def shown(output):
    """The beginning of an answer, as text: it comes from a server, and is only displayed."""
    return clean("\n".join(filter(None, [output.text.strip(), output.errors.strip()])))


def clean(text):
    lines = text.replace("\r", "").replace("\t", " ").split("\n")
    text = "\n".join("".join(c if c.isprintable() else "\ufffd" for c in line) for line in lines)
    return text if len(text) <= MAX_SHOWN else f"{text[:MAX_SHOWN]}…"


def try_detectors(author, server, detectors):
    """Run detectors that may not be saved. Only the audit log keeps a trace of it."""
    details = {"detectors": ", ".join(str(detector) for detector in detectors)}
    record(author, "detectors tried", server, details)
    uses_sudo = bool(server.profile and server.profile.docker_uses_sudo)
    names = [row.target for row in detectors if row.type == Detector.Type.PACKAGE]
    asked = [row.target for row in detectors if row.type == Detector.Type.COMMAND]
    if any(map(kernel.is_kernel_command, asked)):
        names += kernel.PACKAGES  # a collection always knows who provides the packages
    results, texts, system, release = [], [], "", ""
    try:
        with ssh.connect(ssh_target(server), TRIAL_TIMEOUT) as session:
            probe = Probe(session, uses_sudo, names)
            system, release = probe.system, probe.release
            for detector in detectors:
                probe.last_answer = ""
                result = probe.detect(detector)
                results.append((detector, result))
                texts.append("" if result.found else probe.last_answer)
    except ssh.ConnectionFailed as failure:
        reason = f"{failure.status.label}. {CONNECTION_HELP[failure.status]}"
        # What was detected before the failure remains valid.
        results += [(detector, unknown(reason)) for detector in detectors[len(results) :]]
    texts += [""] * (len(results) - len(texts))
    state = combine(result.state for _, result in results)
    return Trial(state, results, system, release, texts)


def preview(*args):
    """What a collection would keep, or None. See PREVIEWS."""
    return next((more(*args) for more in PREVIEWS), None)
