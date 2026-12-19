#!/usr/bin/env python3
import fcntl, pathlib, subprocess, sys
base=pathlib.Path('/opt/hxagent')
with (base/'update.lock').open('a+b') as lock:
    fcntl.flock(lock,fcntl.LOCK_SH)
    sys.exit(subprocess.call([sys.executable,str(base/'agent.py'),sys.argv[1]]))
