from app.connectors import osv
from app.httpclient import FetchError


class _Resp:
    def __init__(self, data):
        self.data = data

    def json(self):
        return self.data


RECORDS = {
    "CVE-1": {"aliases": ["GHSA-a", "GHSA-gone", "GHSA-old", "CVE-2"],
              "affected": [{"ranges": [{"type": "GIT"}]}]},
    "GHSA-a": {"affected": [{"package": {"ecosystem": "Maven", "name": "x"}, "versions": ["1.0"]}]},
    "GHSA-old": {"withdrawn": "2024-01-01",
                 "affected": [{"package": {"ecosystem": "npm", "name": "y"}, "versions": ["1"]}]},
}


class _Http:
    def get(self, url):
        key = url.rsplit("/", 1)[1]
        if key not in RECORDS:
            raise FetchError("404", 404)
        return _Resp(RECORDS[key])


def test_follows_package_aliases_and_skips_withdrawn():
    assert osv.load_rows(_Http(), "http://osv", "CVE-1") == [
        {"ecosystem": "Maven", "package_name": "x", "version_exact": "1.0"}]


def test_unknown_cve():
    assert osv.load_rows(_Http(), "http://osv", "CVE-404") is None


def test_querybatch_url():
    assert osv.querybatch_url("https://api.osv.dev/v1/vulns") == "https://api.osv.dev/v1/querybatch"


class _BatchHttp(_Http):
    def __init__(self):
        self.posted = []

    def post(self, url, json):
        self.posted.append((url, json))
        return _Resp({"results": [{"vulns": [{"id": "GHSA-a"}, {"id": "CVE-9"}]}, {}]})


def test_query_purls_collects_ids():
    http = _BatchHttp()
    ids = osv.query_purls(http, "http://osv/querybatch", ["pkg:npm/x@1.0", "pkg:pypi/y@2"])
    assert ids == {"GHSA-a", "CVE-9"}
    assert http.posted[0][1] == {"queries": [{"package": {"purl": "pkg:npm/x@1.0"}},
                                             {"package": {"purl": "pkg:pypi/y@2"}}]}


def test_cve_ids_for_resolves_aliases_and_skips_withdrawn():
    RECORDS["GHSA-b"] = {"aliases": ["CVE-7", "PYSEC-1"]}
    RECORDS["GHSA-w"] = {"withdrawn": "2024-01-01", "aliases": ["CVE-8"]}
    try:
        assert osv.cve_ids_for(_Http(), "http://osv", {"CVE-3", "GHSA-b", "GHSA-w", "GHSA-404"}) == {"CVE-3", "CVE-7"}
    finally:
        del RECORDS["GHSA-b"], RECORDS["GHSA-w"]
