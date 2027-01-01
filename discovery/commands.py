"""The commands of a discovery, approved by the owner of the project (CAT-9).

Fixed texts: nothing that a server or a person wrote is ever added to them. They read neither the
command line of a program, nor its environment, nor its name, nor the content of a file. None of
them needs a right that a collection does not have.
"""

# Which of the two lists of packages exists here. It says that a file exists, not what it contains.
MANAGER = (
    "if [ -f /var/lib/dpkg/status ]; then echo dpkg; "
    "elif command -v rpm >/dev/null 2>&1; then echo rpm; else echo none; fi"
)
# Three properties, by their names: `show` without them would give the command line.
SERVICES = "systemctl show --no-pager -p Id -p ActiveState -p FragmentPath -- '*.service'"
# -e gives the control group of a socket, which is the name of its service. Without -p, neither
# the name of the program nor its number.
SOCKETS = "ss -H -lntue"
# The packages that own the files of the services. The last line proves that the answer is whole;
# 1 means that no file matches.
OWNERS = {
    "dpkg": (
        "dpkg-query -S '*/systemd/system/*.service'; a=$?; "
        "dpkg-query -S '/etc/init.d/*'; b=$?; echo \"status=$a $b\""
    ),
    # Only the names of the files of the services leave the server.
    "rpm": (
        r"{ rpm -qa --qf '[%{=NAME}\t%{FILENAMES}\n]'; "
        'echo "status=$? 0"; } | '
        "grep -E '/systemd/system/[^/]+[.]service$|/init[.]d/[^/]+$|^status='"
    ),
}
