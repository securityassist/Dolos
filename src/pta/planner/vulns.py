"""Known exploited vulnerabilities, from the versions a scan saw: a local lookup, nothing sent.

The list is CISA's Known Exploited Vulnerabilities catalogue with NVD's affected-version data
(`pta update-cve` writes it to config/cve/known_exploited.json). A service is compared on the
CPE nmap gave it (`cpe:/a:lighttpd:lighttpd:1.4.35`) and gets exactly one outcome:

* **vulnerable**: an exact version inside the affected range of a listed CVE, no sign of a
  distribution package, and every part of the CVE's configuration matches;
* **possibly vulnerable**: the product is listed, but the version is missing or too coarse,
  it is a distribution package (a backport may have fixed it), or the CVE only applies on a
  platform this host did not show;
* **unknown**: nmap did not identify the product, or only guessed the service from its port;
* **no match**: product and version known, and no listed CVE applies.

Nothing is thrown away: the doubtful cases keep their own outcome and reason. Every line is
version-based and not confirmed with a check: Dolos sends nothing beyond its version scan.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEFAULT_PATH = "config/cve/known_exploited.json"
MAX_AGE_DAYS = 30
MAX_CVES = 10        # per service; the newest first
FORMAT = 1

VULNERABLE = "vulnerable"
POSSIBLY = "possibly vulnerable"
UNKNOWN = "unknown"
NO_MATCH = "no match"
OUTCOMES = (VULNERABLE, POSSIBLY, UNKNOWN, NO_MATCH)
_RANK = {VULNERABLE: 0, POSSIBLY: 1, NO_MATCH: 2, UNKNOWN: 3}

# Signs that the software came from a distribution's package: those backport security fixes
# without raising the upstream version, so a version match there proves nothing.
_DISTRO = re.compile(r"ubuntu|debian|\bdeb\d|\+deb|\bel\d|\.el\d|\bfc\d|\.fc\d|suse|"
                     r"raspbian|redhat|red hat|centos|rocky|alma|amzn", re.I)
_WILDCARD = re.compile(r"(^|[.\-])[xX*](?=$|[.\-])")


# --- the list ----------------------------------------------------------------------------


@dataclass
class Cve:
    id: str
    name: str = ""
    added: str = ""            # date CISA added it to the catalogue
    due: str = ""              # CISA's remediation due date for US federal agencies
    ransomware: bool = False   # known use in ransomware campaigns
    configs: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class KevList:
    cves: list[Cve]
    fetched: str = ""
    sha256: str = ""
    path: str = ""
    # (part, vendor, product) -> the CVEs that name it as vulnerable
    index: dict[tuple[str, str, str], list[Cve]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for cve in self.cves:
            for key in {_key(m["cpe"]) for cfg in cve.configs for node in cfg["nodes"]
                        for m in node["matches"] if m.get("vulnerable")}:
                if key:
                    self.index.setdefault(key, []).append(cve)

    @property
    def age_days(self) -> int | None:
        try:
            fetched = datetime.fromisoformat(self.fetched.replace("Z", "+00:00"))
        except ValueError:
            return None
        return (datetime.now(UTC) - fetched).days

    def describe(self) -> dict[str, Any]:
        return {"path": self.path, "fetched": self.fetched, "cves": len(self.cves),
                "sha256": self.sha256}


def load(path: str | Path = DEFAULT_PATH) -> KevList | None:
    """The list, or None when there is none (the match is then skipped, and said so)."""
    p = Path(path)
    try:
        raw = p.read_bytes()
        data = json.loads(raw)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        return None
    cves = [Cve(**{k: v for k, v in c.items() if k in Cve.__dataclass_fields__})
            for c in data.get("cves") or [] if isinstance(c, dict) and c.get("id")]
    return KevList(cves=cves, fetched=str(data.get("fetched") or ""),
                   sha256=hashlib.sha256(raw).hexdigest(), path=str(p))


def path_for(config: str | Path) -> Path:
    """Where the list lives: next to the config (config/ is mounted read-only in the cage)."""
    return Path(config).parent / "cve" / "known_exploited.json"


def status(path: str | Path = DEFAULT_PATH) -> str | None:
    """A warning for `dolos start` and `dolos up`: no list, or an old one. None when fine."""
    kev = load(path)
    if kev is None:
        return ("no list of known exploited vulnerabilities: vuln_scan identifies versions "
                "but cannot check them; run ./dolos update-cve")
    age = kev.age_days
    if age is not None and age > MAX_AGE_DAYS:
        return (f"the list of known exploited vulnerabilities is {age} days old; "
                "run ./dolos update-cve")
    return None


# --- building the list from NVD and CISA (pta update-cve) ----------------------------------


def _config(cfg: dict[str, Any]) -> dict[str, Any]:
    nodes = []
    for node in cfg.get("nodes") or []:
        matches = []
        for m in node.get("cpeMatch") or []:
            entry = {"cpe": str(m.get("criteria") or ""), "vulnerable": bool(m.get("vulnerable"))}
            for src, dst in (("versionStartIncluding", "vs_inc"),
                             ("versionStartExcluding", "vs_exc"),
                             ("versionEndIncluding", "ve_inc"),
                             ("versionEndExcluding", "ve_exc")):
                if m.get(src):
                    entry[dst] = str(m[src])
            if entry["cpe"].startswith("cpe:2.3:"):
                matches.append(entry)
        if matches:
            nodes.append({"operator": str(node.get("operator") or "OR").upper(),
                          "negate": bool(node.get("negate")), "matches": matches})
    return {"operator": str(cfg.get("operator") or "OR").upper(), "nodes": nodes}


def build(nvd_pages: list[dict[str, Any]], kev: dict[str, Any],
          fetched: str | None = None) -> dict[str, Any]:
    """The compact list from NVD's `cves/2.0?hasKev` pages and CISA's KEV catalogue."""
    catalogue = {str(v.get("cveID")): v for v in kev.get("vulnerabilities") or []
                 if isinstance(v, dict)}
    cves = []
    for page in nvd_pages:
        for item in page.get("vulnerabilities") or []:
            c = item.get("cve") or {}
            cid = str(c.get("id") or "")
            if not cid:
                continue
            k = catalogue.get(cid, {})
            configs = [cfg for cfg in (_config(x) for x in c.get("configurations") or [])
                       if cfg["nodes"]]
            cves.append({
                "id": cid,
                "name": str(k.get("vulnerabilityName") or c.get("cisaVulnerabilityName")
                            or "")[:160],
                "added": str(k.get("dateAdded") or c.get("cisaExploitAdd") or ""),
                "due": str(k.get("dueDate") or c.get("cisaActionDue") or ""),
                "ransomware": str(k.get("knownRansomwareCampaignUse") or "").lower() == "known",
                "configs": configs,
            })
    cves.sort(key=lambda c: c["id"])
    return {"format": FORMAT,
            "fetched": fetched or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": {"nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev",
                       "kev": KEV_URL},
            "cves": cves}


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")


def download(timeout: float = 60.0, sleep=None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Fetch the two public lists. The requests name no product of the scanned network: they
    ask for the same catalogue everyone gets."""
    import time
    import urllib.request

    sleep = sleep or time.sleep
    headers = {"User-Agent": "dolos-update-cve", "Accept": "application/json"}

    def get(url: str) -> dict[str, Any]:
        req = urllib.request.Request(url, headers=headers)  # noqa: S310 - fixed https URLs
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return json.loads(resp.read())

    pages, start = [], 0
    while True:
        page = get(f"{NVD_URL}?hasKev&resultsPerPage=2000&startIndex={start}")
        pages.append(page)
        start += int(page.get("resultsPerPage") or 0)
        if not page.get("resultsPerPage") or start >= int(page.get("totalResults") or 0):
            break
        sleep(6)   # NVD allows five requests per 30 seconds without an API key
    return pages, get(KEV_URL)


# --- versions ------------------------------------------------------------------------------


def _tokens(version: str) -> list[int | str]:
    out: list[int | str] = []
    for part in re.split(r"[.\-_:+~]", version.lower()):
        for t in re.findall(r"\d+|[a-z]+", part):
            out.append(int(t) if t.isdigit() else t)
    return out


def compare(a: str, b: str) -> int | None:
    """-1, 0 or 1 for version a against b; None when a is too coarse to tell ('1.4' against
    '1.4.35'). Numbers compare as numbers; a letter part sorts before a number (1.0rc1 < 1.0.1)
    and after the end of the version (1.0 < 1.0p1)."""
    ta, tb = _tokens(a), _tokens(b)
    for i in range(max(len(ta), len(tb))):
        if i >= len(ta):
            rest = tb[i:]
            if all(t == 0 for t in rest):
                return 0
            # '1.0' against '1.0p1': a letter suffix follows the base version (OpenSSH's p1).
            return -1 if isinstance(rest[0], str) else None
        if i >= len(tb):
            rest = ta[i:]
            return 0 if all(t == 0 for t in rest) else 1
        x, y = ta[i], tb[i]
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            return -1 if x < y else 1
        return -1 if isinstance(x, str) else 1
    return 0


def _in_range(version: str, m: dict[str, Any]) -> bool | None:
    """True/False, or None when the version is too coarse to decide."""
    exact = _version_of(m["cpe"])
    if exact not in ("*", "-", ""):
        c = compare(version, exact)
        return None if c is None else c == 0
    checks = ((m.get("vs_inc"), lambda c: c >= 0), (m.get("vs_exc"), lambda c: c > 0),
              (m.get("ve_inc"), lambda c: c <= 0), (m.get("ve_exc"), lambda c: c < 0))
    undecided = False
    for bound, ok in checks:
        if not bound:
            continue
        c = compare(version, bound)
        if c is None:
            undecided = True
        elif not ok(c):
            return False
    return None if undecided else True


# --- CPE names ----------------------------------------------------------------------------


def _fields(cpe: str) -> list[str]:
    if cpe.startswith("cpe:2.3:"):
        return [f.replace("\\", "") for f in re.split(r"(?<!\\):", cpe)[2:]]
    if cpe.startswith("cpe:/"):
        return cpe[5:].split(":")
    return []


def _key(cpe: str) -> tuple[str, str, str] | None:
    f = _fields(cpe)
    return (f[0], f[1].lower(), f[2].lower()) if len(f) >= 3 else None


def _version_of(cpe: str) -> str:
    f = _fields(cpe)
    version = f[3] if len(f) > 3 else ""
    update = f[4] if len(f) > 4 and f[4] not in ("*", "-", "") else ""
    return version + update if version not in ("*", "-", "") else version


# --- the match ----------------------------------------------------------------------------


@dataclass
class ServiceVuln:
    ip: str
    port: int
    banner: str          # product, version and extra info as nmap gave them
    cpe: str
    outcome: str
    reason: str
    cves: list[dict[str, Any]] = field(default_factory=list)
    more: int = 0        # listed CVEs beyond the ten newest that are kept

    def __post_init__(self) -> None:
        if len(self.cves) > MAX_CVES:
            self.cves.sort(key=lambda c: c.get("added") or "", reverse=True)
            self.more += len(self.cves) - MAX_CVES
            del self.cves[MAX_CVES:]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _banner(svc: dict[str, Any]) -> str:
    return " ".join(x for x in (svc.get("product"), svc.get("version"), (
        f"({svc['extrainfo']})" if svc.get("extrainfo") else "")) if x)[:160]


def _host_cpes(services: list[dict[str, Any]]) -> set[tuple[str, str, str]]:
    keys = set()
    for svc in services:
        for c in svc.get("cpe") or []:
            k = _key(c)
            if k:
                keys.add(k)
    return keys


def _cve_entry(cve: Cve, m: dict[str, Any]) -> dict[str, Any]:
    bounds = []
    for k, label in (("vs_inc", ">="), ("vs_exc", ">"), ("ve_inc", "<="), ("ve_exc", "<")):
        if m.get(k):
            bounds.append(f"{label} {m[k]}")
    exact = _version_of(m["cpe"])
    affected = " and ".join(bounds) or (f"= {exact}" if exact not in ("*", "-", "") else "all")
    return {"id": cve.id, "name": cve.name, "added": cve.added, "due": cve.due,
            "ransomware": cve.ransomware, "affected": affected}


def assess(ip: str, svc: dict[str, Any], kev: KevList,
           host_services: list[dict[str, Any]] | None = None) -> ServiceVuln:
    """One outcome for one service. `svc` holds port, name, product, version, extrainfo, cpe
    and guessed, as the planner keeps them."""
    port = int(svc.get("port") or 0)
    banner = _banner(svc)
    app = next((c for c in svc.get("cpe") or [] if c.startswith(("cpe:/a:", "cpe:/h:"))), "")
    cpe = app or next(iter(svc.get("cpe") or []), "")
    if svc.get("guessed") and not svc.get("product"):
        return ServiceVuln(ip, port, banner, cpe, UNKNOWN,
                           "the service was only guessed from its port number")
    if not cpe:
        what = "no product" if not svc.get("product") else "no CPE name for this product"
        return ServiceVuln(ip, port, banner, cpe, UNKNOWN, f"nmap gave {what}")
    key = _key(cpe)
    listed = kev.index.get(key or ("", "", ""), [])
    if not listed:
        return ServiceVuln(ip, port, banner, cpe, NO_MATCH,
                           "no known exploited vulnerability for this product")
    version = _version_of(cpe)
    if version in ("", "*", "-"):
        raw = str(svc.get("version") or "").split(" ")[0]
        version = raw if re.match(r"\d", raw) else ""
    platform = _host_cpes(host_services or [svc])
    distro = bool(_DISTRO.search(f"{svc.get('version', '')} {svc.get('extrainfo', '')}"))
    found: dict[str, list[dict[str, Any]]] = {VULNERABLE: [], POSSIBLY: []}
    reasons: list[str] = []
    for cve in listed:
        best: tuple[str, dict[str, Any], str] | None = None
        for cfg in cve.configs:
            hit = _config_hit(cfg, key, version, platform)
            if hit is None:
                continue
            outcome, m, why = hit
            if best is None or _RANK[outcome] < _RANK[best[0]]:
                best = (outcome, m, why)
        if best is None:
            continue
        outcome, m, why = best
        if outcome == VULNERABLE and distro:
            outcome, why = POSSIBLY, ("a distribution package: a backported fix keeps the "
                                      "upstream version")
        found[outcome].append(_cve_entry(cve, m))
        if outcome == POSSIBLY and why not in reasons:
            reasons.append(why)
    if found[VULNERABLE]:
        return ServiceVuln(ip, port, banner, cpe, VULNERABLE,
                           f"version {version} is inside the affected range",
                           found[VULNERABLE] + found[POSSIBLY])
    if found[POSSIBLY]:
        return ServiceVuln(ip, port, banner, cpe, POSSIBLY, "; ".join(reasons),
                           found[POSSIBLY])
    return ServiceVuln(ip, port, banner, cpe, NO_MATCH,
                       f"version {version} is outside every affected range" if version
                       else "no listed CVE applies")


def _config_hit(cfg: dict[str, Any], key: tuple[str, str, str] | None, version: str,
                platform: set[tuple[str, str, str]]) -> tuple[str, dict[str, Any], str] | None:
    """How a CVE configuration applies to this service: (outcome, the matching entry, why),
    or None when it does not."""
    mine, other_nodes = None, []
    for node in cfg["nodes"]:
        hits = [m for m in node["matches"] if m.get("vulnerable") and _key(m["cpe"]) == key]
        if hits and mine is None and not node.get("negate"):
            mine = hits
        else:
            other_nodes.append(node)
    if mine is None:
        return None
    if not version:
        return POSSIBLY, mine[0], "no version from nmap"
    if _WILDCARD.search(version):
        return POSSIBLY, mine[0], f"version {version} is not exact"
    decided = None
    for m in mine:
        r = _in_range(version, m)
        if r is True:
            decided = (VULNERABLE, m, "")
            break
        if r is None and decided is None:
            decided = (POSSIBLY, m, f"version {version} is too coarse to tell")
    if decided is None:
        return None
    if decided[0] == VULNERABLE and cfg.get("operator") == "AND" and other_nodes:
        needed = [n for n in other_nodes if not n.get("negate")]
        if not all(any(_key(m["cpe"]) in platform for m in n["matches"]) for n in needed):
            names = sorted({":".join((_key(m["cpe"]) or ("", "", ""))[1:])
                            for n in needed for m in n["matches"]})[:3]
            return POSSIBLY, decided[1], ("applies only together with "
                                          + ", ".join(names) + ", which this host did not show")
    return decided


def assess_host(ip: str, services: list[dict[str, Any]], kev: KevList) -> list[ServiceVuln]:
    return [assess(ip, svc, kev, services) for svc in services]


def counts(vulns: list[dict[str, Any]]) -> dict[str, int]:
    out = dict.fromkeys(OUTCOMES, 0)
    for v in vulns:
        if v.get("outcome") in out:
            out[v["outcome"]] += 1
    return out
