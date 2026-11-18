# Vulnerable test app

A small Python web server (`app.py`) with known flaws: reflected XSS on `/search?q=` and SQL injection on `/item?id=`. Its `requirements.txt` pins old packages on purpose. The end-to-end scan tests run Security Agent against it and expect to find them.

**Do not fix it and do not update `requirements.txt`.** The old versions (`flask==0.12`, `requests==2.6.0`, `pyyaml==3.12`) are intentional: the dependency scanners need real CVEs to report. Dependabot is switched off for this folder in `.github/dependabot.yml`.

Never run it on a network you do not control. It is for `127.0.0.1` only.
