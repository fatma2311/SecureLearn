"""
Lecture 7 demo: predictable temp file names vs mkstemp (run on Linux:  python3 tempfile_demo.py).

1. UNSAFE: the program writes to /tmp/securelearn_report.txt. An attacker who guesses the name
   creates a symlink there first, pointing at a file the program can write (here: victim.txt).
   The program follows the link and overwrites the victim file.
2. SAFE: tempfile.mkstemp() picks a random name and opens it with O_CREAT | O_EXCL, so it fails
   instead of following a planted link, and the file gets mode 600.
Only harmless files in a private demo folder are used.
"""
import os
import stat
import tempfile

demo_dir = tempfile.mkdtemp(prefix="l7_demo_")
victim = os.path.join(demo_dir, "victim.txt")
with open(victim, "w") as f:
    f.write("IMPORTANT DATA\n")

# ---- 1. unsafe: predictable name + plain open() follows the attacker's symlink
predictable = os.path.join(demo_dir, "securelearn_report.txt")
os.symlink(victim, predictable)                     # the "attacker" plants a link
with open(predictable, "w") as f:                   # the program does not notice
    f.write("report data\n")
print("UNSAFE: victim.txt now contains:", open(victim).read().strip())

# ---- 2. safe: O_EXCL refuses to open an existing path (including a symlink)
try:
    fd = os.open(predictable, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
except FileExistsError:
    print("SAFE:   O_EXCL refused the planted link (FileExistsError)")

fd, safe_path = tempfile.mkstemp(dir=demo_dir, suffix=".part")   # what security/files.py uses
os.close(fd)
print("SAFE:   mkstemp created", os.path.basename(safe_path),
      "with mode", oct(stat.S_IMODE(os.stat(safe_path).st_mode)))
