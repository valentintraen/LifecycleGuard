"""The folder of the backups: opened one level at a time, without ever following a link.

Its root is mounted by the administrator of the machine. The interface only chooses a folder inside.
"""

import errno
import os
import re
import stat

ROOT = "/backups"
MAX_DEPTH = 3
_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)
# Written by the job and by deploy/backup.sh. Never a file that ends with .partial.
FILE = re.compile(r"lifecycleguard-(\d{8}-\d{6})\.dump", re.ASCII)
_OPEN = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class FolderError(Exception):
    """The message can be displayed."""


def check_folder(text):
    """A relative folder, "" for the root itself. ValueError for anything else."""
    parts = text.split("/") if text else []
    if len(parts) > MAX_DEPTH or not all(_PART.fullmatch(part) for part in parts):
        raise ValueError("unexpected character")
    return text


def explain(error):
    if error.errno in (errno.ENOSPC, errno.EDQUOT):
        return "The disk of the backups is full."
    if error.errno in (errno.EACCES, errno.EPERM, errno.EROFS):
        return "The worker has no right to write in the folder of the backups."
    if error.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
        return "The folder of the backups does not exist, is not mounted, or is a link."
    return "The folder of the backups cannot be used."


class Folder:
    """Everything is done from an open folder: replacing it by a link meanwhile changes nothing."""

    def __init__(self, folder="", create=False, root=None):
        self.parts = [part for part in check_folder(folder).split("/") if part]
        self.create, self.root, self.fd = create, root or ROOT, None

    def __enter__(self):
        try:
            self.fd = os.open(self.root, _OPEN)
            for part in self.parts:
                self._enter(part)
        except OSError as error:
            self.__exit__()
            raise FolderError(explain(error)) from None
        return self

    def __exit__(self, *_):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def _enter(self, part):
        if self.create:
            try:
                os.mkdir(part, 0o700, dir_fd=self.fd)
            except FileExistsError:
                pass
        inside = os.open(part, _OPEN, dir_fd=self.fd)
        os.close(self.fd)
        self.fd = inside

    def is_writable(self):
        return os.access(".", os.W_OK | os.X_OK, dir_fd=self.fd)

    def size(self, name):
        """None if there is no such file: a link or a folder is not one."""
        try:
            found = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        return found.st_size if stat.S_ISREG(found.st_mode) else None

    def files(self):
        """{name: size} of what has the name of a complete backup."""
        names = [name for name in os.listdir(self.fd) if FILE.fullmatch(name)]
        sizes = {name: self.size(name) for name in names}
        return {name: size for name, size in sizes.items() if size}

    def new(self, name):
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        return os.open(name, flags, 0o600, dir_fd=self.fd)

    def rename(self, former, name):
        if self.size(name) is not None:
            raise FileExistsError(errno.EEXIST, "a backup has this name")
        os.rename(former, name, src_dir_fd=self.fd, dst_dir_fd=self.fd)
        os.fsync(self.fd)

    def delete(self, name):
        """False if there was no such file."""
        try:
            os.unlink(name, dir_fd=self.fd)
        except FileNotFoundError:
            return False
        return True
