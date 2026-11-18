"""Clear Python cache files."""
import os
import shutil

cache_dirs = [
    "security-agent/__pycache__",
    "security-agent/scanners/__pycache__"
]

for cache_dir in cache_dirs:
    if os.path.exists(cache_dir):
        shutil.rmtree(cache_dir)

# Clean .pyc files from scanners directory
scanners_dir = "security-agent/scanners"
if os.path.exists(scanners_dir):
    for file in os.listdir(scanners_dir):
        if file.endswith(".pyc"):
            filepath = os.path.join(scanners_dir, file)
            os.remove(filepath)

print("Cache cleared successfully")