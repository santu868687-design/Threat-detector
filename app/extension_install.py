"""Resolve project release links and the optional Mozilla-signed artifact."""

import json
import re
from urllib.parse import urlsplit
from zipfile import BadZipFile, ZipFile

STORES = {
    "chrome": ("chromewebstore.google.com", r"/detail/(?:[a-z0-9-]+/)?[a-p]{32}/?"),
    "edge": (
        "microsoftedge.microsoft.com",
        r"/addons/detail/(?:[a-z0-9-]+/)?[a-p]{32}/?",
    ),
    "firefox": (
        "addons.mozilla.org",
        r"/(?:[a-zA-Z0-9-]+/)?(?:firefox|android)/addon/[a-zA-Z0-9_-]+/?",
    ),
}


def store_link(browser, value):
    host, path_pattern = STORES[browser]
    try:
        url = urlsplit(value.strip())
    except ValueError:
        return None
    if (
        url.scheme != "https"
        or url.netloc != host
        or not re.fullmatch(path_pattern, url.path)
    ):
        return None
    return url._replace(query="", fragment="").geturl()


def release_xpi(root, path):
    """Recognize the expected release shape. Firefox validates the signature."""
    try:
        version = json.loads(
            (root / "extension" / "manifest.json").read_text(encoding="utf-8-sig")
        )["version"]
        with ZipFile(path) as package:
            info = package.getinfo("manifest.json")
            if info.file_size > 65536:
                return None
            manifest = json.loads(package.read(info))
            gecko = manifest["browser_specific_settings"]["gecko"]
            names = {name.lower() for name in package.namelist()}
            if (
                manifest["version"] == version
                and gecko["id"] == "phishguard@ai-phishguard.example"
                and "meta-inf/manifest.mf" in names
                and ("meta-inf/mozilla.rsa" in names or "meta-inf/cose.sig" in names)
            ):
                return path
    except OSError, BadZipFile, ValueError, TypeError, KeyError, RuntimeError:
        pass
    return None
