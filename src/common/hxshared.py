"""HyperX RMM shared stores: keep a SQLite database in a group-shared folder writable by the whole group.

Several stores live in a setgid folder shared by two services, for example the automation store in
/var/lib/hyperx-rmm/automation (root's automation engine and the dashboard, group hxops-automation). The services run
with umask 0007, but SQLite creates a new database file with mode 0644 minus the umask, so the file came out 0640: the
service that happened to create it could write it and the other one could only read it ("attempt to write a readonly
database"). group_writable() gives the group read and write on a file the caller owns; the installer repairs files
that are already in place (installer/provision.py, ensure_dirs).
"""
import os


def group_writable(path):
    """Add group read and write to path when this process owns it. Never raises."""
    try:
        st = os.stat(path)
        if st.st_uid == os.geteuid() and st.st_mode & 0o060 != 0o060:
            os.chmod(path, (st.st_mode | 0o060) & 0o7777)
    except OSError:
        pass
