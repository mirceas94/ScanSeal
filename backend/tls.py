"""TLS context for the app's own downloads (EPSS, CISA, release checks, GitHub size check).

Python trusts what is in the Windows certificate store at that moment. A clean Windows PC holds only a few root
certificates and fetches the rest when a browser first needs one, so a host such as epss.empiricalsecurity.com (Amazon
root) failed there with "unable to get local issuer certificate" (VM run 7). The Mozilla list that ships with certifi is
added on top: more roots are trusted, verification and host-name checks stay on.
"""
import ssl


def context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()      # the system store first
    try:
        import certifi
        ctx.load_verify_locations(cafile=certifi.where())
    except Exception:       # certifi missing or unreadable: the system store alone, as before
        pass
    return ctx
