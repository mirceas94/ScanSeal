"""Built-in secret check (scanners/sast_scanner.py): a password line is found in code AND config files, and the walk skips
dependency folders, big files and binary-looking types. (A VM test showed secret.txt was never read.)"""
import asyncio
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.sast_scanner import SASTScanner, secret_files

LINE = 'password = "hunter2hunter2"\n'


def test_secret_files_walk():
    d = tempfile.mkdtemp()
    want = ["secret.txt", "app.py", ".env", ".env.local", "config.yml", "settings.json", "db.properties", "run.sh"]
    skip = ["logo.png", "data.bin"]
    for n in want + skip:
        open(os.path.join(d, n), "w").write(LINE)
    os.makedirs(os.path.join(d, "node_modules", "pkg"))
    open(os.path.join(d, "node_modules", "pkg", "x.js"), "w").write(LINE)
    os.makedirs(os.path.join(d, ".git"))
    open(os.path.join(d, ".git", "config"), "w").write(LINE)
    open(os.path.join(d, "huge.txt"), "w").write(LINE * 100000)       # over 1 MB
    got = sorted(os.path.relpath(p, d) for p in secret_files(d))
    assert got == sorted(want), got


def test_password_found_in_each_type():
    d = tempfile.mkdtemp()
    names = ["secret.txt", ".env", "config.yml", "settings.json"]
    for n in names:
        open(os.path.join(d, n), "w").write(LINE)
    scanner = SASTScanner()
    for p in secret_files(d):
        found = asyncio.run(scanner._check_secrets_in_file(p))
        assert len(found) == 1 and found[0].rule_id == "secret.password", p


def test_names_and_empty_defaults_are_not_secrets():
    """Lines from ScanSeal's own code that the check reported as High (a self-scan): field names, types, empty defaults."""
    d = tempfile.mkdtemp()
    code = {
        "server.py": ['    password: SecretStr = SecretStr("")', "    api_key: Optional[SecretStr] = None",
                      "            api_key = api_key.strip()", '    password: str = field(default="", repr=False)',
                      '    password=a.password.get_secret_value(), username_field=a.username_field,',
                      'ZAP_API_KEY = os.environ.get("ZAP_API_KEY", "")'],
        "scan.ts": ["  password: string", "      if (a.password) auth.password = a.password",
                    "body: JSON.stringify({ provider, api_key: key || null })"],
    }
    scanner = SASTScanner()
    for name, lines in code.items():
        p = os.path.join(d, name)
        open(p, "w").write("\n".join(lines) + "\n")
        found = asyncio.run(scanner._check_secrets_in_file(p))
        assert not found, (name, [f.location for f in found])
    # still found: a quoted literal in code (also as a JSON key), an unquoted value in a config file
    for name, line in [("a.py", 'api_key = "sk-live-0123456789"'), ("b.json", '{"password": "hunter2hunter2"}'),
                       (".env", "PASSWORD=hunter2hunter2"), ("c.yml", "api_key: sk-live-0123456789")]:
        p = os.path.join(d, name)
        open(p, "w").write(line + "\n")
        assert len(asyncio.run(scanner._check_secrets_in_file(p))) == 1, name


if __name__ == "__main__":
    test_secret_files_walk()
    test_password_found_in_each_type()
    test_names_and_empty_defaults_are_not_secrets()
    print("secret files: ok")
