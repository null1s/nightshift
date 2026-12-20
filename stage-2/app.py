#!/usr/bin/env python3
"""Exposure — Stage 2 HTTP service.

Extends stage-1 (challenges/exposure/spec/stage-1.md) per stage-2.md: packages belong to
one of four ecosystems (`plain`, `wren`, `heron`, `crane`), each with its own version
syntax and order; upgrades of a non-plain package to one version share a plan slot; the
feed can yank a release; a deployment can be frozen; the service can take over a stage-1
export; and operations gets a browser dashboard.
"""
from __future__ import annotations

import functools
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
LOG_PATH = os.path.join(DATA_DIR, "log.jsonl")
FORMAT_MARKER = "exposure-stage2-v1"
OLD_FORMAT_MARKER = "exposure-stage1-v1"

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
MAX_VERSION_LEN = 64

ID_RE = re.compile(r'^[A-Za-z0-9_.:-]{1,64}$')
PACKAGE_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,63}$')
NUMBER_RE = re.compile(r'^(0|[1-9]\d{0,8})$')


# --------------------------------------------------------------------------------------
# errors
# --------------------------------------------------------------------------------------

class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str | None = None):
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message or code


def err(code: str, message: str | None = None) -> dict:
    return {"error": {"code": code, "message": message or code}}


# --------------------------------------------------------------------------------------
# generic validation helpers
# --------------------------------------------------------------------------------------

def check_keys(obj, allowed, where="body"):
    if not isinstance(obj, dict):
        raise ApiError(422, "validation_failed", f"{where} must be an object")
    extra = set(obj) - set(allowed)
    if extra:
        raise ApiError(422, "validation_failed", f"unexpected field in {where}: {sorted(extra)}")


def require_str(obj, key, regex=None):
    if key not in obj or not isinstance(obj[key], str) or not obj[key]:
        raise ApiError(422, "validation_failed", f"{key} must be a non-empty string")
    v = obj[key]
    if regex and not regex.match(v):
        raise ApiError(422, "validation_failed", f"{key} is malformed")
    return v


def require_int(obj, key, lo=None, hi=None):
    if key not in obj or isinstance(obj[key], bool) or not isinstance(obj[key], int):
        raise ApiError(422, "validation_failed", f"{key} must be an integer")
    v = obj[key]
    if lo is not None and v < lo:
        raise ApiError(422, "validation_failed", f"{key} too small")
    if hi is not None and v > hi:
        raise ApiError(422, "validation_failed", f"{key} too large")
    return v


def require_windows(obj):
    if "windows" not in obj or not isinstance(obj["windows"], list) or not obj["windows"]:
        raise ApiError(422, "validation_failed", "windows must be a non-empty list")
    seen = set()
    for w in obj["windows"]:
        if isinstance(w, bool) or not isinstance(w, int) or not 0 <= w <= 6:
            raise ApiError(422, "validation_failed", "windows entries must be 0..6")
        if w in seen:
            raise ApiError(422, "validation_failed", "windows must be distinct")
        seen.add(w)
    return list(obj["windows"])


def require_ecosystem(obj):
    if "ecosystem" not in obj:
        return "plain"
    eco = obj["ecosystem"]
    if not isinstance(eco, str) or eco not in ECOSYSTEMS:
        raise ApiError(422, "validation_failed", "unknown ecosystem")
    return eco


def require_package(obj, key="package"):
    pkg = require_str(obj, key)
    if not PACKAGE_RE.match(pkg):
        raise ApiError(422, "validation_failed", "bad package")
    return pkg


# --------------------------------------------------------------------------------------
# versions: one parser + order per ecosystem
# --------------------------------------------------------------------------------------

def parse_number(s):
    if not isinstance(s, str) or not NUMBER_RE.match(s):
        return None
    return int(s)


PLAIN_RE = re.compile(r'^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$')


def parse_plain(text: str):
    m = PLAIN_RE.match(text)
    if not m:
        return None
    return tuple(int(g) for g in m.groups())


WREN_RE = re.compile(
    r'^(\d{1,9})\.(\d{1,9})\.(\d{1,9})'
    r'(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?'
    r'(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$')


def parse_wren(text: str):
    m = WREN_RE.match(text)
    if not m:
        return None
    maj, minr, pat = (parse_number(g) for g in m.groups()[:3])
    if maj is None or minr is None or pat is None:
        return None
    pre = m.group(4)
    if pre is None:
        return (maj, minr, pat, 1, ())
    idents = []
    for ident in pre.split('.'):
        if not ident:
            return None
        if re.fullmatch(r'\d+', ident):
            n = parse_number(ident)
            if n is None:
                return None
            idents.append((1, n))
        elif re.fullmatch(r'[0-9A-Za-z-]+', ident):
            idents.append((0, ident))
        else:
            return None
    return (maj, minr, pat, 0, tuple(idents))


HERON_RE = re.compile(
    r'^(?:(\d{1,9})!)?(\d{1,9}(?:\.\d{1,9}){0,4})((?:a|b|rc)\d{1,9}|\.post\d{1,9}|\.dev\d{1,9})?$')


def parse_heron(text: str):
    m = HERON_RE.match(text)
    if not m:
        return None
    epoch_s, release_s, suffix = m.groups()
    epoch = 0
    if epoch_s is not None:
        epoch = parse_number(epoch_s)
        if epoch is None:
            return None
    release = []
    for p in release_s.split('.'):
        n = parse_number(p)
        if n is None:
            return None
        release.append(n)
    release = tuple(release) + (0,) * (5 - len(release))
    if suffix is None:
        suf_kind, suf_num = 4, 0
    elif suffix.startswith('.dev'):
        suf_kind, suf_num = 0, parse_number(suffix[4:])
    elif suffix.startswith('.post'):
        suf_kind, suf_num = 5, parse_number(suffix[5:])
    elif suffix.startswith('rc'):
        suf_kind, suf_num = 3, parse_number(suffix[2:])
    elif suffix.startswith('a'):
        suf_kind, suf_num = 1, parse_number(suffix[1:])
    elif suffix.startswith('b'):
        suf_kind, suf_num = 2, parse_number(suffix[1:])
    else:
        return None
    if suf_num is None:
        return None
    return (epoch, release, suf_kind, suf_num)


CRANE_RE = re.compile(r'^(?:(\d{1,9}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?$')


def parse_crane_part(s: str):
    if not s:
        return None
    out = []
    i, n = 0, len(s)
    while i < n:
        start = i
        while i < n and not s[i].isdigit():
            i += 1
        out.append(('nd', s[start:i]))
        start = i
        while i < n and s[i].isdigit():
            i += 1
        raw = s[start:i]
        if len(raw) > 9:
            return None
        out.append(('d', int(raw) if raw else 0))
    return tuple(out)


def parse_crane(text: str):
    m = CRANE_RE.match(text)
    if not m:
        return None
    epoch_s, upstream_s, revision_s = m.groups()
    epoch = 0
    if epoch_s is not None:
        epoch = parse_number(epoch_s)
        if epoch is None:
            return None
    upstream = parse_crane_part(upstream_s)
    if upstream is None:
        return None
    revision = parse_crane_part(revision_s or '0')
    if revision is None:
        return None
    return (epoch, upstream, revision)


def crane_char_rank(c):
    if c is None:
        return 0
    if c == '~':
        return -1
    if c.isalpha():
        return 1000 + ord(c)
    if c == '.':
        return 100000
    if c == '+':
        return 100001
    return 50000


def crane_cmp_nondigit(a: str, b: str) -> int:
    n = max(len(a), len(b))
    for i in range(n):
        ca = a[i] if i < len(a) else None
        cb = b[i] if i < len(b) else None
        ra, rb = crane_char_rank(ca), crane_char_rank(cb)
        if ra != rb:
            return -1 if ra < rb else 1
    return 0


def crane_cmp_part(ra, rb) -> int:
    n = max(len(ra), len(rb))
    for i in range(n):
        if i < len(ra):
            kind_a, val_a = ra[i]
        else:
            kind_a, val_a = ('d', 0) if i % 2 == 1 else ('nd', '')
        if i < len(rb):
            kind_b, val_b = rb[i]
        else:
            kind_b, val_b = ('d', 0) if i % 2 == 1 else ('nd', '')
        if kind_a == 'd':
            if val_a != val_b:
                return -1 if val_a < val_b else 1
        else:
            c = crane_cmp_nondigit(val_a, val_b)
            if c != 0:
                return c
    return 0


def crane_cmp(a, b) -> int:
    ea, ua, raa = a
    eb, ub, rb = b
    if ea != eb:
        return -1 if ea < eb else 1
    c = crane_cmp_part(ua, ub)
    if c != 0:
        return c
    return crane_cmp_part(raa, rb)


PARSERS = {"plain": parse_plain, "wren": parse_wren, "heron": parse_heron, "crane": parse_crane}


def parse_eco_version(ecosystem: str, text):
    if not isinstance(text, str) or not text.isascii() or len(text) > MAX_VERSION_LEN:
        return None
    return PARSERS[ecosystem](text)


def require_eco_version(ecosystem, obj, key="version"):
    text = require_str(obj, key)
    v = parse_eco_version(ecosystem, text)
    if v is None:
        raise ApiError(422, "validation_failed", "bad version")
    return text, v


def version_lt(ecosystem: str, a, b) -> bool:
    if a == b:
        return False
    if ecosystem == "crane":
        return crane_cmp(a, b) < 0
    return a < b


def version_gt(ecosystem: str, a, b) -> bool:
    if a == b:
        return False
    if ecosystem == "crane":
        return crane_cmp(a, b) > 0
    return a > b


def sort_versions(ecosystem: str, versions):
    if ecosystem == "crane":
        return sorted(versions, key=functools.cmp_to_key(crane_cmp))
    return sorted(versions)


def in_range(ecosystem: str, v, rng: dict) -> bool:
    lo_s, hi_s = rng["introduced"], rng["fixed"]
    lo = parse_eco_version(ecosystem, lo_s) if lo_s is not None else None
    hi = parse_eco_version(ecosystem, hi_s) if hi_s is not None else None
    if lo is not None and version_lt(ecosystem, v, lo):
        return False
    if hi is not None and not version_lt(ecosystem, v, hi):
        return False
    return True


def fix_by(opened_day: int, severity: int) -> int:
    for floor, days in FIX_BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def compute_weight(criticality, severity, exploited_day, day, fix_by_day) -> int:
    exploited = exploited_day is not None and exploited_day <= day
    late = day > fix_by_day
    return criticality * severity * (10 if exploited else 1) * (5 if late else 1)


# --------------------------------------------------------------------------------------
# state
# --------------------------------------------------------------------------------------

def pkg_key_str(k) -> str:
    return f"{k[0]}/{k[1]}"


def pkg_key_parse(s: str):
    eco, pkg = s.split("/", 1)
    return (eco, pkg)


class State:
    def __init__(self):
        self.lock = threading.RLock()
        self.teams: dict = {}
        self.deployments: dict = {}
        self.tokens: dict = {}
        self.ever_tokens: set = set()
        self.releases: dict = {}       # (eco,pkg) -> {canonical_version_tuple: original_text}
        self.advisories: dict = {}
        self.by_package: dict = {}     # (eco,pkg) -> set(advisory_id)
        self.exposures: dict = {}      # (dep_id, advisory_id) -> {"ecosystem","package","opened_day"}
        self.plans: dict = {}
        self.yanked: dict = {}         # (eco,pkg) -> set(original_text)
        self.frozen: dict = {}         # deployment_id -> [{"from":int,"until":int}]
        self.highest_day: int = 0
        self.idempotency: dict = {}
        self._log_fh = None
        os.makedirs(DATA_DIR, exist_ok=True)
        self._load()

    def _load(self):
        if os.path.exists(LOG_PATH):
            with open(LOG_PATH, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    self._replay(json.loads(line))
        self._log_fh = open(LOG_PATH, "a", encoding="utf-8")

    def _replay(self, record):
        op = record["op"]
        if op == "reset":
            do_reset(self, record["body"])
        elif op == "import":
            do_import(self, record["document"])
        elif op == "call":
            ident = _ident_from_str(record["identity"])
            vbody = VALIDATORS[record["endpoint"]](record["body"])
            core_dispatch(self, ident, record["identity"], record["key"], record["url"],
                          record["endpoint"], record["path_args"], record["body"], vbody, replay=True)

    def write_log(self, record, truncate=False):
        line = json.dumps(record, separators=(",", ":"))
        if truncate:
            tmp = LOG_PATH + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, LOG_PATH)
            if self._log_fh:
                self._log_fh.close()
            self._log_fh = open(LOG_PATH, "a", encoding="utf-8")
        else:
            self._log_fh.write(line + "\n")
            self._log_fh.flush()
            os.fsync(self._log_fh.fileno())


# --------------------------------------------------------------------------------------
# reset
# --------------------------------------------------------------------------------------

def validate_reset_body(body):
    check_keys(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
    if not isinstance(body.get("teams"), list):
        raise ApiError(422, "validation_failed", "teams must be a list")
    teams, team_ids, all_tokens = {}, set(), set()
    for t in body["teams"]:
        check_keys(t, {"team_id", "token"}, where="teams[]")
        tid = require_str(t, "team_id", regex=ID_RE)
        tok = require_str(t, "token")
        if tid in team_ids:
            raise ApiError(422, "validation_failed", "duplicate team_id")
        team_ids.add(tid)
        if tok in all_tokens:
            raise ApiError(422, "validation_failed", "duplicate token")
        all_tokens.add(tok)
        teams[tid] = {"team_id": tid, "token": tok}
    if not isinstance(body.get("deployments"), list):
        raise ApiError(422, "validation_failed", "deployments must be a list")
    deployments, dep_ids = {}, set()
    for d in body["deployments"]:
        check_keys(d, {"deployment_id", "team_id", "criticality", "windows"}, where="deployments[]")
        did = require_str(d, "deployment_id", regex=ID_RE)
        tid = require_str(d, "team_id", regex=ID_RE)
        if tid not in teams:
            raise ApiError(422, "validation_failed", "unknown team_id")
        crit = require_int(d, "criticality", 1, 5)
        windows = require_windows(d)
        if did in dep_ids:
            raise ApiError(422, "validation_failed", "duplicate deployment_id")
        dep_ids.add(did)
        deployments[did] = {"deployment_id": did, "team_id": tid, "criticality": crit,
                            "windows": windows, "packages": {}, "last_scan_day": None}
    feed_token = require_str(body, "feed_token")
    scanner_token = require_str(body, "scanner_token")
    ops_token = require_str(body, "ops_token")
    for tok in (feed_token, scanner_token, ops_token):
        if tok in all_tokens:
            raise ApiError(422, "validation_failed", "duplicate token")
        all_tokens.add(tok)
    return teams, deployments, feed_token, scanner_token, ops_token


def do_reset(state: State, body: dict):
    teams, deployments, feed_token, scanner_token, ops_token = validate_reset_body(body)
    state.teams = teams
    state.deployments = deployments
    state.tokens = {feed_token: {"kind": "feed"}, scanner_token: {"kind": "scanner"},
                    ops_token: {"kind": "ops"}}
    for tid, t in teams.items():
        state.tokens[t["token"]] = {"kind": "team", "team_id": tid}
    state.ever_tokens = set(state.tokens.keys())
    state.releases = {}
    state.advisories = {}
    state.by_package = {}
    state.exposures = {}
    state.plans = {}
    state.yanked = {}
    state.frozen = {}
    state.highest_day = 0
    state.idempotency = {}


# --------------------------------------------------------------------------------------
# export / import (native stage-2, and upgrade from a stage-1 document)
# --------------------------------------------------------------------------------------

def export_document(state: State) -> dict:
    return {
        "_format": FORMAT_MARKER,
        "teams": state.teams,
        "deployments": {did: {**d, "packages": {pkg_key_str(k): v for k, v in d["packages"].items()}}
                        for did, d in state.deployments.items()},
        "tokens": {tok: dict(ident) for tok, ident in state.tokens.items()},
        "ever_tokens": sorted(state.ever_tokens),
        "releases": {pkg_key_str(k): sorted(texts.values()) for k, texts in state.releases.items()},
        "advisories": {aid: dict(a) for aid, a in state.advisories.items()},
        "by_package": {pkg_key_str(k): sorted(ids) for k, ids in state.by_package.items()},
        "exposures": {f"{d}/{a}": dict(exp) for (d, a), exp in state.exposures.items()},
        "plans": {str(day): plan for day, plan in state.plans.items()},
        "yanked": {pkg_key_str(k): sorted(texts) for k, texts in state.yanked.items()},
        "frozen": {did: list(fs) for did, fs in state.frozen.items()},
        "highest_day": state.highest_day,
        "idempotency": [{"identity": ident, "key": key, "record": rec}
                        for (ident, key), rec in state.idempotency.items()],
    }


def do_import(state: State, doc: dict):
    if not isinstance(doc, dict):
        raise ApiError(422, "validation_failed", "not a document this service produced")
    fmt = doc.get("_format")
    if fmt == OLD_FORMAT_MARKER:
        _do_import_stage1(state, doc)
        return
    if fmt != FORMAT_MARKER:
        raise ApiError(422, "validation_failed", "not a document this service produced")
    try:
        teams = {k: {"team_id": v["team_id"], "token": v["token"]} for k, v in doc["teams"].items()}
        deployments = {}
        for k, v in doc["deployments"].items():
            packages = {pkg_key_parse(ks): vv for ks, vv in v["packages"].items()}
            deployments[k] = {"deployment_id": v["deployment_id"], "team_id": v["team_id"],
                              "criticality": v["criticality"], "windows": list(v["windows"]),
                              "packages": packages, "last_scan_day": v["last_scan_day"]}
        tokens = {k: dict(v) for k, v in doc["tokens"].items()}
        ever_tokens = set(doc["ever_tokens"])
        releases = {}
        for ks, texts in doc["releases"].items():
            key = pkg_key_parse(ks)
            table = {}
            for text in texts:
                vt = parse_eco_version(key[0], text)
                if vt is None:
                    raise ValueError(f"bad release version {text!r}")
                table[vt] = text
            releases[key] = table
        advisories = {k: dict(v) for k, v in doc["advisories"].items()}
        by_package = {pkg_key_parse(ks): set(ids) for ks, ids in doc["by_package"].items()}
        exposures = {}
        for key, exp in doc["exposures"].items():
            d_id, a_id = key.split("/", 1)
            exposures[(d_id, a_id)] = dict(exp)
        plans = {int(k): v for k, v in doc["plans"].items()}
        yanked = {pkg_key_parse(ks): set(texts) for ks, texts in doc.get("yanked", {}).items()}
        frozen = {did: list(fs) for did, fs in doc.get("frozen", {}).items()}
        highest_day = int(doc["highest_day"])
        idempotency = {}
        for row in doc["idempotency"]:
            idempotency[(row["identity"], row["key"])] = row["record"]
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ApiError(422, "validation_failed", f"malformed document: {exc}") from exc
    state.teams = teams
    state.deployments = deployments
    state.tokens = tokens
    state.ever_tokens = ever_tokens
    state.releases = releases
    state.advisories = advisories
    state.by_package = by_package
    state.exposures = exposures
    state.plans = plans
    state.yanked = yanked
    state.frozen = frozen
    state.highest_day = highest_day
    state.idempotency = idempotency


def _do_import_stage1(state: State, doc: dict):
    try:
        teams = {k: {"team_id": v["team_id"], "token": v["token"]} for k, v in doc["teams"].items()}
        deployments = {}
        for k, v in doc["deployments"].items():
            packages = {("plain", pkg): ver for pkg, ver in v["packages"].items()}
            deployments[k] = {"deployment_id": v["deployment_id"], "team_id": v["team_id"],
                              "criticality": v["criticality"], "windows": list(v["windows"]),
                              "packages": packages, "last_scan_day": v["last_scan_day"]}
        tokens = {k: dict(v) for k, v in doc["tokens"].items()}
        ever_tokens = set(doc["ever_tokens"])
        releases = {}
        for pkg, texts in doc["releases"].items():
            table = {}
            for text in texts:
                vt = parse_plain(text)
                if vt is None:
                    raise ValueError(f"bad release version {text!r}")
                table[vt] = text
            releases[("plain", pkg)] = table
        advisories = {}
        for aid, a in doc["advisories"].items():
            adv = dict(a)
            adv["ecosystem"] = "plain"
            advisories[aid] = adv
        by_package = {("plain", pkg): set(ids) for pkg, ids in doc["by_package"].items()}
        exposures = {}
        for key, exp in doc["exposures"].items():
            d_id, a_id = key.split("/", 1)
            exposures[(d_id, a_id)] = {"ecosystem": "plain", "package": exp["package"],
                                       "opened_day": exp["opened_day"]}
        plans = {int(k): v for k, v in doc["plans"].items()}
        highest_day = int(doc["highest_day"])
        idempotency = {}
        for row in doc["idempotency"]:
            idempotency[(row["identity"], row["key"])] = row["record"]
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise ApiError(422, "validation_failed", f"malformed document: {exc}") from exc
    state.teams = teams
    state.deployments = deployments
    state.tokens = tokens
    state.ever_tokens = ever_tokens
    state.releases = releases
    state.advisories = advisories
    state.by_package = by_package
    state.exposures = exposures
    state.plans = plans
    state.yanked = {}
    state.frozen = {}
    state.highest_day = highest_day
    state.idempotency = idempotency


# --------------------------------------------------------------------------------------
# per-endpoint body validation
# --------------------------------------------------------------------------------------

def validate_releases(body):
    check_keys(body, {"ecosystem", "package", "version", "day"})
    eco = require_ecosystem(body)
    package = require_package(body)
    version_text, _ = require_eco_version(eco, body)
    day = require_int(body, "day", lo=0)
    return {"ecosystem": eco, "package": package, "version": version_text, "day": day}


def validate_advisories(body):
    check_keys(body, {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day"})
    advisory_id = require_str(body, "advisory_id", regex=ID_RE)
    eco = require_ecosystem(body)
    package = require_package(body)
    raw_ranges = body.get("ranges")
    if not isinstance(raw_ranges, list) or not 1 <= len(raw_ranges) <= 10:
        raise ApiError(422, "validation_failed", "ranges must hold 1 to 10 entries")
    ranges = []
    for r in raw_ranges:
        check_keys(r, {"introduced", "fixed"}, where="ranges[]")
        intro, fixed = r.get("introduced"), r.get("fixed")
        v_intro = v_fixed = None
        if intro is not None:
            v_intro = parse_eco_version(eco, intro)
            if v_intro is None:
                raise ApiError(422, "validation_failed", "bad introduced version")
        if fixed is not None:
            v_fixed = parse_eco_version(eco, fixed)
            if v_fixed is None:
                raise ApiError(422, "validation_failed", "bad fixed version")
        if v_intro is not None and v_fixed is not None and not version_lt(eco, v_intro, v_fixed):
            raise ApiError(422, "validation_failed", "introduced must be older than fixed")
        ranges.append({"introduced": intro, "fixed": fixed})
    severity = require_int(body, "severity", 0, 100)
    likelihood = require_int(body, "likelihood", 0, 1000)
    day = require_int(body, "day", lo=0)
    return {"advisory_id": advisory_id, "ecosystem": eco, "package": package, "ranges": ranges,
            "severity": severity, "likelihood": likelihood, "day": day}


def validate_exploited(body):
    check_keys(body, {"day"})
    return {"day": require_int(body, "day", lo=0)}


def validate_scans(body):
    check_keys(body, {"day", "packages"})
    day = require_int(body, "day", lo=0)
    if not isinstance(body.get("packages"), list):
        raise ApiError(422, "validation_failed", "packages must be a list")
    seen, packages = set(), []
    for p in body["packages"]:
        check_keys(p, {"ecosystem", "package", "version"}, where="packages[]")
        eco = require_ecosystem(p)
        pkg = require_package(p)
        ver, _ = require_eco_version(eco, p)
        key = (eco, pkg)
        if key in seen:
            raise ApiError(422, "validation_failed", "package listed twice")
        seen.add(key)
        packages.append({"ecosystem": eco, "package": pkg, "version": ver})
    return {"day": day, "packages": packages}


def validate_changes(body):
    check_keys(body, {"day", "criticality", "windows"})
    day = require_int(body, "day", lo=0)
    if "criticality" not in body and "windows" not in body:
        raise ApiError(422, "validation_failed", "need criticality or windows")
    out = {"day": day}
    if "criticality" in body:
        out["criticality"] = require_int(body, "criticality", 1, 5)
    if "windows" in body:
        out["windows"] = require_windows(body)
    return out


def validate_tokens(body):
    check_keys(body, {"role", "team_id", "token", "day"})
    has_role, has_team = "role" in body, "team_id" in body
    if has_role == has_team:
        raise ApiError(422, "validation_failed", "name exactly one of role or team_id")
    day = require_int(body, "day", lo=0)
    token = require_str(body, "token")
    out = {"day": day, "token": token}
    if has_role:
        role = body["role"]
        if role not in ("feed", "scanner"):
            raise ApiError(422, "validation_failed", "role must be feed or scanner")
        out["role"] = role
    else:
        out["team_id"] = require_str(body, "team_id", regex=ID_RE)
    return out


def validate_plans(body):
    check_keys(body, {"day", "slots"})
    day = require_int(body, "day", lo=0)
    slots = require_int(body, "slots", 0, 1000)
    return {"day": day, "slots": slots}


def validate_yanks(body):
    check_keys(body, {"ecosystem", "package", "version", "day"})
    eco = require_ecosystem(body)
    package = require_package(body)
    version_text = require_str(body, "version")
    v = parse_eco_version(eco, version_text)
    if v is None:
        raise ApiError(422, "validation_failed", "bad version")
    day = require_int(body, "day", lo=0)
    return {"ecosystem": eco, "package": package, "version": version_text, "day": day}


def validate_freezes(body):
    check_keys(body, {"deployment_id", "from", "until", "day"})
    deployment_id = require_str(body, "deployment_id", regex=ID_RE)
    day = require_int(body, "day", lo=0)
    frm = require_int(body, "from", lo=0)
    until = require_int(body, "until", lo=0)
    if frm < day:
        raise ApiError(422, "validation_failed", "from must be at least day")
    if until < frm:
        raise ApiError(422, "validation_failed", "until must be at least from")
    return {"deployment_id": deployment_id, "from": frm, "until": until, "day": day}


# --------------------------------------------------------------------------------------
# business logic
# --------------------------------------------------------------------------------------

def biz_releases(state: State, ident, path_args, body):
    key = (body["ecosystem"], body["package"])
    vtuple = parse_eco_version(body["ecosystem"], body["version"])
    table = state.releases.setdefault(key, {})
    if vtuple in table:
        raise ApiError(409, "already_released")
    table[vtuple] = body["version"]
    return 201, {"release": {"ecosystem": body["ecosystem"], "package": body["package"],
                             "version": body["version"], "day": body["day"]}}


def biz_advisories(state: State, ident, path_args, body):
    aid = body["advisory_id"]
    if aid in state.advisories:
        raise ApiError(409, "already_exists")
    eco, package, ranges = body["ecosystem"], body["package"], body["ranges"]
    advisory = {"advisory_id": aid, "ecosystem": eco, "package": package, "ranges": ranges,
                "severity": body["severity"], "likelihood": body["likelihood"],
                "published_day": body["day"], "exploited_day": None}
    state.advisories[aid] = advisory
    state.by_package.setdefault((eco, package), set()).add(aid)
    for dep in state.deployments.values():
        key = (eco, package)
        if key in dep["packages"]:
            v = parse_eco_version(eco, dep["packages"][key])
            if v is not None and any(in_range(eco, v, r) for r in ranges):
                ek = (dep["deployment_id"], aid)
                if ek not in state.exposures:
                    state.exposures[ek] = {"ecosystem": eco, "package": package,
                                           "opened_day": body["day"]}
    return 201, {"advisory": dict(advisory)}


def biz_exploited(state: State, ident, path_args, body):
    adv = state.advisories[path_args["advisory_id"]]
    if adv["exploited_day"] is not None:
        raise ApiError(409, "already_exploited")
    adv["exploited_day"] = body["day"]
    return 200, {"advisory": dict(adv)}


def recompute_deployment_exposures(state: State, dep_id: str, day: int):
    dep = state.deployments[dep_id]
    running = dep["packages"]
    candidate_aids = set()
    for key in running:
        candidate_aids |= state.by_package.get(key, set())
    for (d_id, a_id) in list(state.exposures.keys()):
        if d_id == dep_id:
            candidate_aids.add(a_id)
    for aid in candidate_aids:
        adv = state.advisories[aid]
        key = (dep_id, aid)
        pkg_key = (adv["ecosystem"], adv["package"])
        v_str = running.get(pkg_key)
        exposed = False
        if v_str is not None:
            v = parse_eco_version(adv["ecosystem"], v_str)
            exposed = v is not None and any(in_range(adv["ecosystem"], v, r) for r in adv["ranges"])
        if exposed:
            if key not in state.exposures:
                state.exposures[key] = {"ecosystem": adv["ecosystem"], "package": adv["package"],
                                        "opened_day": day}
        else:
            state.exposures.pop(key, None)


def biz_scans(state: State, ident, path_args, body):
    dep_id, day, packages = path_args["deployment_id"], body["day"], body["packages"]
    for p in packages:
        key = (p["ecosystem"], p["package"])
        vtuple = parse_eco_version(p["ecosystem"], p["version"])
        if vtuple not in state.releases.get(key, {}):
            raise ApiError(409, "unknown_release")
    dep = state.deployments[dep_id]
    dep["packages"] = {(p["ecosystem"], p["package"]): p["version"] for p in packages}
    dep["last_scan_day"] = day
    recompute_deployment_exposures(state, dep_id, day)
    return 200, {"deployment": deployment_view(dep)}


def biz_changes(state: State, ident, path_args, body):
    dep = state.deployments[path_args["deployment_id"]]
    if "criticality" in body:
        dep["criticality"] = body["criticality"]
    if "windows" in body:
        dep["windows"] = body["windows"]
    return 200, {"deployment": deployment_view(dep)}


def biz_tokens(state: State, ident, path_args, body):
    token, day = body["token"], body["day"]
    if token in state.ever_tokens:
        raise ApiError(409, "token_taken")
    if "role" in body:
        role = body["role"]
        old = next((t for t, i in state.tokens.items() if i.get("kind") == role), None)
        if old is not None:
            del state.tokens[old]
        state.tokens[token] = {"kind": role}
        state.ever_tokens.add(token)
        return 200, {"token": {"role": role, "day": day}}
    team_id = body["team_id"]
    if team_id not in state.teams:
        raise ApiError(404, "not_found")
    old = next((t for t, i in state.tokens.items()
               if i.get("kind") == "team" and i.get("team_id") == team_id), None)
    if old is not None:
        del state.tokens[old]
    state.tokens[token] = {"kind": "team", "team_id": team_id}
    state.ever_tokens.add(token)
    return 200, {"token": {"team_id": team_id, "day": day}}


def is_frozen(state: State, dep_id: str, day: int) -> bool:
    return any(f["from"] <= day <= f["until"] for f in state.frozen.get(dep_id, ()))


def is_yanked(state: State, eco: str, package: str, vtuple) -> bool:
    for text in state.yanked.get((eco, package), ()):
        if parse_eco_version(eco, text) == vtuple:
            return True
    return False


def biz_plans(state: State, ident, path_args, body):
    day, slots = body["day"], body["slots"]
    if day in state.plans:
        raise ApiError(409, "already_planned")
    candidates = []
    for (dep_id, aid), exp in state.exposures.items():
        dep = state.deployments[dep_id]
        if day % 7 not in dep["windows"] or is_frozen(state, dep_id, day):
            continue
        adv = state.advisories[aid]
        eco, package = exp["ecosystem"], exp["package"]
        key = (eco, package)
        cur_text = dep["packages"].get(key)
        if cur_text is None:
            continue
        cur_v = parse_eco_version(eco, cur_text)
        if cur_v is None:
            continue
        newer = [v for v in state.releases.get(key, {})
                if version_gt(eco, v, cur_v) and not is_yanked(state, eco, package, v)]
        outside = [v for v in newer if not any(in_range(eco, v, r) for r in adv["ranges"])]
        if not outside:
            continue
        outside = sort_versions(eco, outside)
        due = fix_by(exp["opened_day"], adv["severity"])
        weight = compute_weight(dep["criticality"], adv["severity"], adv["exploited_day"], day, due)
        candidates.append((weight, dep_id, aid, eco, package, outside))
    candidates.sort(key=lambda c: (-c[0], c[1], c[2]))

    upgrades, used_pairs, allocated_groups = [], set(), set()
    cost = 0
    for _, dep_id, _aid, eco, package, outside in candidates:
        pair = (dep_id, eco, package)
        if pair in used_pairs:
            continue
        # The oldest closing version that still leaves the plan within its slot budget: a
        # non-oldest version can be the right pick when its (ecosystem, package, version)
        # group is already paid for by another deployment's upgrade, costing nothing extra,
        # while the true-oldest version would need a slot of its own.
        chosen = None
        for v in outside:
            group = (eco, package, v) if eco != "plain" else None
            added = 1 if eco == "plain" else (0 if group in allocated_groups else 1)
            if cost + added <= slots:
                chosen = (v, group, added)
                break
        if chosen is None:
            continue
        v, group, added = chosen
        used_pairs.add(pair)
        if group is not None:
            allocated_groups.add(group)
        cost += added
        version_text = state.releases[(eco, package)][v]
        upgrades.append({"deployment_id": dep_id, "ecosystem": eco, "package": package,
                         "version": version_text})
    plan = {"day": day, "slots": slots, "upgrades": upgrades}
    state.plans[day] = plan
    return 201, {"plan": plan}


def biz_yanks(state: State, ident, path_args, body):
    eco, package, version_text, day = body["ecosystem"], body["package"], body["version"], body["day"]
    key = (eco, package)
    vtuple = parse_eco_version(eco, version_text)
    table = state.releases.get(key, {})
    if vtuple not in table:
        raise ApiError(409, "unknown_release")
    released_text = table[vtuple]
    if is_yanked(state, eco, package, vtuple):
        raise ApiError(409, "already_yanked")
    state.yanked.setdefault(key, set()).add(released_text)
    return 200, {"yank": {"ecosystem": eco, "package": package, "version": released_text, "day": day}}


def biz_freezes(state: State, ident, path_args, body):
    dep_id = body["deployment_id"]
    dep = state.deployments.get(dep_id)
    if dep is None or (ident["kind"] == "team" and dep["team_id"] != ident["team_id"]):
        raise ApiError(404, "not_found")
    frm, until, day = body["from"], body["until"], body["day"]
    state.frozen.setdefault(dep_id, []).append({"from": frm, "until": until})
    return 201, {"freeze": {"deployment_id": dep_id, "from": frm, "until": until, "day": day}}


BUSINESS = {
    "releases": biz_releases, "advisories": biz_advisories, "exploited": biz_exploited,
    "scans": biz_scans, "changes": biz_changes, "tokens": biz_tokens, "plans": biz_plans,
    "yanks": biz_yanks, "freezes": biz_freezes,
}

VALIDATORS = {
    "releases": validate_releases, "advisories": validate_advisories, "exploited": validate_exploited,
    "scans": validate_scans, "changes": validate_changes, "tokens": validate_tokens,
    "plans": validate_plans, "yanks": validate_yanks, "freezes": validate_freezes,
}


# --------------------------------------------------------------------------------------
# idempotency + stale-time core
# --------------------------------------------------------------------------------------

def _ident_from_str(identity_str: str) -> dict:
    if identity_str in ("feed", "scanner", "ops"):
        return {"kind": identity_str}
    _, _, team_id = identity_str.partition(":")
    return {"kind": "team", "team_id": team_id}


def core_dispatch(state: State, ident, identity_str, key, url_path, endpoint, path_args, raw_body,
                  vbody, replay=False):
    """`raw_body` (as received, before ecosystem defaulting) is what idempotency keys and
    replays compare against — "the same body" in the spec's literal sense, and the only way
    a retry of a request from before `ecosystem` existed still matches. `vbody` (validated,
    with defaults filled in) is what business logic actually runs on."""
    idk = (identity_str, key)
    existing = state.idempotency.get(idk)
    if existing is not None:
        if existing["path"] == url_path and existing["body"] == raw_body:
            return existing["status"], existing["response"]
        return 409, err("idempotency_key_reuse")
    day = vbody.get("day")
    if day is not None and day < state.highest_day:
        status, response = 409, err("stale_time")
    else:
        try:
            status, response = BUSINESS[endpoint](state, ident, path_args, vbody)
        except ApiError as exc:
            status, response = exc.status, err(exc.code, exc.message)
    if status in (200, 201) and day is not None:
        state.highest_day = max(state.highest_day, day)
    state.idempotency[idk] = {"path": url_path, "body": raw_body, "status": status,
                              "response": response}
    if not replay:
        state.write_log({"op": "call", "identity": identity_str, "key": key, "url": url_path,
                         "endpoint": endpoint, "path_args": path_args, "body": raw_body})
    return status, response


# --------------------------------------------------------------------------------------
# views
# --------------------------------------------------------------------------------------

def deployment_view(dep: dict) -> dict:
    packages = sorted(dep["packages"].items(), key=lambda kv: (kv[0][0], kv[0][1]))
    return {
        "deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
        "criticality": dep["criticality"], "windows": sorted(dep["windows"]),
        "packages": [{"ecosystem": k[0], "package": k[1], "version": v} for k, v in packages],
        "last_scan_day": dep["last_scan_day"],
    }


def advisory_view(adv: dict) -> dict:
    return {
        "advisory_id": adv["advisory_id"], "ecosystem": adv["ecosystem"], "package": adv["package"],
        "ranges": adv["ranges"], "severity": adv["severity"], "likelihood": adv["likelihood"],
        "published_day": adv["published_day"], "exploited_day": adv["exploited_day"],
    }


# --------------------------------------------------------------------------------------
# read-only handlers
# --------------------------------------------------------------------------------------

def parse_exposures_query(qs):
    limit = 100
    if "limit" in qs:
        raw = qs["limit"][0]
        if not raw.isdigit() or not 1 <= int(raw) <= 500:
            raise ApiError(422, "validation_failed", "limit out of range")
        limit = int(raw)
    after = None
    if "after" in qs:
        raw = qs["after"][0]
        parts = raw.split("/")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise ApiError(422, "validation_failed", "after must be <deployment_id>/<advisory_id>")
        after = (parts[0], parts[1])
    dep_filter = qs.get("deployment_id", [None])[0]
    eco_filter = qs.get("ecosystem", [None])[0]
    if eco_filter is not None and eco_filter not in ECOSYSTEMS:
        raise ApiError(422, "validation_failed", "unknown ecosystem")
    return dep_filter, limit, after, eco_filter


def h_exposures(state: State, ident, path_args, qs):
    dep_filter, limit, after, eco_filter = parse_exposures_query(qs)
    if dep_filter is not None:
        dep = state.deployments.get(dep_filter)
        if dep is None or (ident["kind"] == "team" and dep["team_id"] != ident["team_id"]):
            raise ApiError(404, "not_found")
    rows = []
    for (d_id, a_id), exp in state.exposures.items():
        dep = state.deployments[d_id]
        if ident["kind"] == "team" and dep["team_id"] != ident["team_id"]:
            continue
        if dep_filter is not None and d_id != dep_filter:
            continue
        if eco_filter is not None and exp["ecosystem"] != eco_filter:
            continue
        adv = state.advisories[a_id]
        due = fix_by(exp["opened_day"], adv["severity"])
        rows.append((d_id, a_id, {
            "deployment_id": d_id, "advisory_id": a_id, "ecosystem": exp["ecosystem"],
            "package": exp["package"], "version": dep["packages"].get((exp["ecosystem"], exp["package"])),
            "opened_day": exp["opened_day"], "fix_by": due,
            "exploited": adv["exploited_day"] is not None, "overdue": state.highest_day > due,
        }))
    rows.sort(key=lambda r: (r[0], r[1]))
    if after is not None:
        rows = [r for r in rows if (r[0], r[1]) > after]
    page = rows[:limit]
    return 200, {"exposures": [r[2] for r in page], "has_more": len(rows) > limit}


def h_summary(state: State, ident, path_args, qs):
    day = state.highest_day
    open_count = overdue = exploited_open = risk = 0
    for (d_id, a_id), exp in state.exposures.items():
        dep, adv = state.deployments[d_id], state.advisories[a_id]
        due = fix_by(exp["opened_day"], adv["severity"])
        open_count += 1
        if day > due:
            overdue += 1
        if adv["exploited_day"] is not None:
            exploited_open += 1
        risk += compute_weight(dep["criticality"], adv["severity"], adv["exploited_day"], day, due)
    return 200, {"day": day, "open_exposures": open_count, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}


def h_get_deployment(state: State, ident, path_args, qs):
    return 200, {"deployment": deployment_view(state.deployments[path_args["deployment_id"]])}


def h_get_advisory(state: State, ident, path_args, qs):
    return 200, {"advisory": advisory_view(state.advisories[path_args["advisory_id"]])}


GET_HANDLERS = {
    "get_deployment": h_get_deployment, "get_advisory": h_get_advisory,
    "exposures": h_exposures, "summary": h_summary,
}


# --------------------------------------------------------------------------------------
# routing
# --------------------------------------------------------------------------------------

ROUTES = [
    ("GET", re.compile(r'^/deployments/(?P<deployment_id>[^/]+)$'), "get", "get_deployment",
     {"team", "ops"}, None),
    ("GET", re.compile(r'^/advisories/(?P<advisory_id>[^/]+)$'), "get", "get_advisory",
     {"ops"}, None),
    ("GET", re.compile(r'^/exposures$'), "get", "exposures", {"team", "ops"}, None),
    ("GET", re.compile(r'^/summary$'), "get", "summary", {"ops"}, None),
    ("POST", re.compile(r'^/tokens$'), "mutate", "tokens", {"ops"}, validate_tokens),
    ("POST", re.compile(r'^/releases$'), "mutate", "releases", {"feed"}, validate_releases),
    ("POST", re.compile(r'^/advisories$'), "mutate", "advisories", {"feed"}, validate_advisories),
    ("POST", re.compile(r'^/advisories/(?P<advisory_id>[^/]+)/exploited$'), "mutate", "exploited",
     {"feed"}, validate_exploited),
    ("POST", re.compile(r'^/deployments/(?P<deployment_id>[^/]+)/scans$'), "mutate", "scans",
     {"scanner"}, validate_scans),
    ("POST", re.compile(r'^/deployments/(?P<deployment_id>[^/]+)/changes$'), "mutate", "changes",
     {"ops"}, validate_changes),
    ("POST", re.compile(r'^/plans$'), "mutate", "plans", {"ops"}, validate_plans),
    ("POST", re.compile(r'^/yanks$'), "mutate", "yanks", {"feed"}, validate_yanks),
    ("POST", re.compile(r'^/freezes$'), "mutate", "freezes", {"team", "ops"}, validate_freezes),
]


def get_identity(state: State, headers):
    auth = headers.get("Authorization")
    if not auth or not auth.startswith("Bearer "):
        raise ApiError(401, "unauthenticated")
    token = auth[len("Bearer "):]
    if not token:
        raise ApiError(401, "unauthenticated")
    ident = state.tokens.get(token)
    if ident is None:
        raise ApiError(401, "unauthenticated")
    return ident


def ident_str(ident) -> str:
    return ident["kind"] if ident["kind"] != "team" else f"team:{ident['team_id']}"


def get_idem_key(headers) -> str:
    key = headers.get("Idempotency-Key")
    if key is None or not 1 <= len(key) <= 200:
        raise ApiError(422, "validation_failed", "Idempotency-Key header required")
    return key


def check_get_path_ids(state: State, ident, endpoint, path_args):
    if endpoint == "get_deployment":
        dep = state.deployments.get(path_args["deployment_id"])
        if dep is None or (ident["kind"] == "team" and dep["team_id"] != ident["team_id"]):
            raise ApiError(404, "not_found")
    elif endpoint == "get_advisory":
        if path_args["advisory_id"] not in state.advisories:
            raise ApiError(404, "not_found")


def check_mutate_path_ids(state: State, endpoint, path_args):
    if endpoint in ("scans", "changes"):
        if path_args["deployment_id"] not in state.deployments:
            raise ApiError(404, "not_found")
    elif endpoint == "exploited":
        if path_args["advisory_id"] not in state.advisories:
            raise ApiError(404, "not_found")


def parse_json_object(raw_body: bytes) -> dict:
    if not raw_body:
        raise ApiError(422, "validation_failed", "missing body")
    try:
        data = json.loads(raw_body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ApiError(422, "validation_failed", "invalid JSON") from exc
    if not isinstance(data, dict):
        raise ApiError(422, "validation_failed", "body must be an object")
    return data


def handle(state: State, method: str, path: str, qs: dict, headers, raw_body: bytes):
    if method == "GET" and path == "/health":
        return 200, {}

    if method == "GET" and path == "/dashboard":
        return 200, DASHBOARD_HTML, "text/html; charset=utf-8"

    if method == "POST" and path == "/_test/reset":
        body = parse_json_object(raw_body)
        with state.lock:
            do_reset(state, body)
            state.write_log({"op": "reset", "body": body}, truncate=True)
        return 204, None

    if method == "POST" and path == "/_test/import":
        body = parse_json_object(raw_body)
        with state.lock:
            do_import(state, body)
            state.write_log({"op": "import", "document": body}, truncate=True)
        return 204, None

    if method == "GET" and path == "/_test/export":
        with state.lock:
            return 200, export_document(state)

    for rmethod, pattern, kind, endpoint, roles, validator in ROUTES:
        if rmethod != method:
            continue
        match = pattern.match(path)
        if not match:
            continue
        path_args = match.groupdict()
        with state.lock:
            ident = get_identity(state, headers)
            if ident["kind"] not in roles:
                raise ApiError(403, "forbidden")
            if kind == "get":
                check_get_path_ids(state, ident, endpoint, path_args)
                return GET_HANDLERS[endpoint](state, ident, path_args, qs)
            check_mutate_path_ids(state, endpoint, path_args)
            body = parse_json_object(raw_body)
            vbody = validator(body)
            key = get_idem_key(headers)
            return core_dispatch(state, ident, ident_str(ident), key, path, endpoint, path_args,
                                 body, vbody)

    raise ApiError(404, "not_found")


# --------------------------------------------------------------------------------------
# dashboard
# --------------------------------------------------------------------------------------

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Exposure dashboard</title>
<style>
body { font-family: sans-serif; margin: 2em; }
#fleet { display: none; }
#dashboard-error { display: none; color: #900; }
table { border-collapse: collapse; margin-top: 1em; }
td, th { border: 1px solid #ccc; padding: 0.3em 0.6em; text-align: left; }
</style>
</head>
<body>
<h1>Exposure dashboard</h1>
<div>
  <label>Ops token: <input type="text" data-testid="dashboard-token"></label>
  <button type="button" data-testid="dashboard-open">Open</button>
  <button type="button" data-testid="dashboard-refresh">Refresh</button>
</div>
<div id="dashboard-error" data-testid="dashboard-error"></div>
<div id="fleet">
  <h2>Summary</h2>
  <table>
    <tr><th>Day</th><td data-testid="summary-day"></td></tr>
    <tr><th>Open exposures</th><td data-testid="summary-open-exposures"></td></tr>
    <tr><th>Overdue</th><td data-testid="summary-overdue"></td></tr>
    <tr><th>Exploited open</th><td data-testid="summary-exploited-open"></td></tr>
    <tr><th>Risk</th><td data-testid="summary-risk"></td></tr>
  </table>
  <h2>Exposures</h2>
  <label>Ecosystem:
    <select data-testid="exposures-ecosystem">
      <option value="">All ecosystems</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </label>
  <div id="exposures" data-testid="exposures"></div>
</div>
<script>
function q(sel) { return document.querySelector(sel); }

async function loadFleet() {
  var token = q('[data-testid="dashboard-token"]').value;
  var eco = q('[data-testid="exposures-ecosystem"]').value;
  var errorEl = q('[data-testid="dashboard-error"]');
  var fleetEl = document.getElementById('fleet');
  errorEl.style.display = 'none';
  errorEl.textContent = '';
  fleetEl.style.display = 'none';
  try {
    var sres = await fetch('/summary', { headers: { Authorization: 'Bearer ' + token } });
    if (!sres.ok) {
      var ebody = {};
      try { ebody = await sres.json(); } catch (e) {}
      errorEl.textContent = (ebody.error && ebody.error.message) || ('error ' + sres.status);
      errorEl.style.display = 'block';
      return;
    }
    var summary = await sres.json();
    var fields = ['day', 'open-exposures', 'overdue', 'exploited-open', 'risk'];
    var keys = ['day', 'open_exposures', 'overdue', 'exploited_open', 'risk'];
    for (var i = 0; i < fields.length; i++) {
      q('[data-testid="summary-' + fields[i] + '"]').textContent = String(summary[keys[i]]);
    }
    var qs = '?limit=50' + (eco ? '&ecosystem=' + encodeURIComponent(eco) : '');
    var eres = await fetch('/exposures' + qs, { headers: { Authorization: 'Bearer ' + token } });
    var container = q('[data-testid="exposures"]');
    container.innerHTML = '';
    if (eres.ok) {
      var data = await eres.json();
      for (var j = 0; j < data.exposures.length; j++) {
        var e = data.exposures[j];
        var rowId = 'exposure-' + e.deployment_id + '/' + e.advisory_id;
        var row = document.createElement('div');
        row.setAttribute('data-testid', rowId);
        var pkg = document.createElement('span');
        pkg.setAttribute('data-testid', rowId + '-package');
        pkg.textContent = e.ecosystem + ' ' + e.package;
        var ver = document.createElement('span');
        ver.setAttribute('data-testid', rowId + '-version');
        ver.textContent = e.version;
        var due = document.createElement('span');
        due.setAttribute('data-testid', rowId + '-due');
        due.textContent = String(e.fix_by);
        var state = document.createElement('span');
        state.setAttribute('data-testid', rowId + '-state');
        state.textContent = e.exploited ? 'exploited' : (e.overdue ? 'overdue' : 'open');
        row.appendChild(pkg);
        row.appendChild(document.createTextNode(' '));
        row.appendChild(ver);
        row.appendChild(document.createTextNode(' '));
        row.appendChild(due);
        row.appendChild(document.createTextNode(' '));
        row.appendChild(state);
        container.appendChild(row);
      }
    }
    fleetEl.style.display = 'block';
  } catch (ex) {
    errorEl.textContent = 'request failed: ' + ex;
    errorEl.style.display = 'block';
  }
}

q('[data-testid="dashboard-open"]').addEventListener('click', loadFleet);
q('[data-testid="dashboard-refresh"]').addEventListener('click', loadFleet);
q('[data-testid="exposures-ecosystem"]').addEventListener('change', loadFleet);
</script>
</body>
</html>
"""


# --------------------------------------------------------------------------------------
# HTTP plumbing
# --------------------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "ExposureStage2/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, content_type="application/json"):
        if body is None:
            payload = b""
        elif content_type.startswith("text/html"):
            payload = body.encode("utf-8")
        else:
            payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def _dispatch(self, method):
        try:
            parts = urlsplit(self.path)
            qs = parse_qs(parts.query)
            length = int(self.headers.get("Content-Length") or 0)
            raw_body = self.rfile.read(length) if length else b""
            result = handle(self.server.state, method, parts.path, qs, self.headers, raw_body)
            if len(result) == 3:
                status, resp, ctype = result
                self._send(status, resp, ctype)
            else:
                status, resp = result
                self._send(status, resp)
        except ApiError as exc:
            self._send(exc.status, err(exc.code, exc.message))
        except Exception:  # pylint: disable=broad-except
            self._send(500, err("internal_error", "unexpected error"))

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler_cls, state):
        super().__init__(addr, handler_cls)
        self.state = state


def main():
    port = int(os.environ.get("PORT", "8080"))
    state = State()
    server = Server(("0.0.0.0", port), Handler, state)
    server.serve_forever()


if __name__ == "__main__":
    main()
