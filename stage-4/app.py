#!/usr/bin/env python3
"""Exposure — Stage 4 HTTP service.

Extends stage-3 per stage-4.md: a feed may amend or withdraw an advisory, or learn late
that it was exploited; a scan may arrive up to 14 days late; `GET /exposures` and
`GET /summary` can read a day as the service knew it at an earlier point (`known`); a team
may accept the risk of an exposure until a day; and `POST /_test/import` also accepts a
stage-3 export.

Because what a deployment ran and what an advisory covered can each change for days
already in the past (a late scan, an amendment), exposure existence, `opened_day`,
`fix_by` and `via` are never tracked incrementally — they are derived fresh, at read
time, from the full scan and advisory-revision history, "by moment" exactly as
stage-4.md's "Exposures over time" states it. The "live" view is just that derivation at
`as_of = highest accepted day`.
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
FORMAT_MARKER = "exposure-stage4-v1"
STAGE3_FORMAT_MARKER = "exposure-stage3-v1"
STAGE2_FORMAT_MARKER = "exposure-stage2-v1"
OLD_FORMAT_MARKER = "exposure-stage1-v1"

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
MAX_VERSION_LEN = 64
LATE_SCAN_DAYS = 14   # stage-4.md, "Late scans"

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


def get_requires(state, eco: str, package: str, vtuple) -> list:
    """What the release `vtuple` of `(eco, package)` requires (stage-3.md, "Requirements")."""
    return state.release_requires.get((eco, package, vtuple), [])


def holds_requirement(eco: str, running_text, rng: dict) -> bool:
    """Whether a requirement's range holds for the version the deployment runs (None: it
    does not run the required package at all, so it does not hold)."""
    if running_text is None:
        return False
    v = parse_eco_version(eco, running_text)
    return v is not None and in_range(eco, v, rng)


def first_broken_requirement(state, running: dict, moved_keys: set):
    """The first requirement, on or of a package in `moved_keys`, that does not hold given
    `running` ((eco,pkg) -> version text); or None. Mirrors stage-3.md's amended rule 3."""
    for key, vtext in running.items():
        eco = key[0]
        vtuple = parse_eco_version(eco, vtext)
        if vtuple is None:
            continue
        for req in get_requires(state, eco, key[1], vtuple):
            dep_key = (eco, req["package"])
            if key in moved_keys or dep_key in moved_keys:
                if not holds_requirement(eco, running.get(dep_key), req["range"]):
                    return key, dep_key, req["range"]
    return None


def compute_via(state, running: dict) -> dict:
    """For each package key of `running` ({key: version text}), the top-level packages that
    reach it (stage-3.md, "Top-level packages"), as sorted package names."""
    edges = {}
    for key, vtext in running.items():
        eco = key[0]
        vtuple = parse_eco_version(eco, vtext)
        reqs = get_requires(state, eco, key[1], vtuple) if vtuple is not None else []
        edges[key] = [(eco, r["package"]) for r in reqs if (eco, r["package"]) in running]
    required = {d for found in edges.values() for d in found}
    via = {key: set() for key in running}
    tops = sorted(set(running) - required)
    for top in tops:
        seen, stack = set(), [top]
        while stack:
            key = stack.pop()
            if key not in seen:
                seen.add(key)
                via[key].add(top[1])
                stack.extend(edges.get(key, ()))
    return {key: sorted(names) for key, names in via.items()}


# --------------------------------------------------------------------------------------
# exposures over time (stage-4.md): an advisory's ranges/severity and a deployment's
# running packages are each a step function of day (and, for late scans, acceptance
# order); exposure existence and `fix_by` are derived from both, fresh, at read time.
# --------------------------------------------------------------------------------------

def advisory_revisions_as_of(adv: dict, moment: int):
    """`(ranges, severity)` of `adv` at the end of day `moment`, or None if not yet
    published, or withdrawn by then (stage-4.md, "Exposures over time")."""
    if moment < adv["published_day"]:
        return None
    if adv["withdrawn_day"] is not None and moment >= adv["withdrawn_day"]:
        return None
    ranges, severity = None, None
    for rday, rranges, rseverity in adv["revisions"]:
        if rday > moment:
            break
        if rranges is not None:
            ranges = rranges
        if rseverity is not None:
            severity = rseverity
    return ranges, severity


def advisory_breakpoints(adv: dict) -> set:
    days = {adv["published_day"]}
    for rday, _, _ in adv["revisions"]:
        days.add(rday)
    if adv["withdrawn_day"] is not None:
        days.add(adv["withdrawn_day"])
    return days


def compute_cutoff_seq(state, known: int) -> int:
    """The seq of the first accepted request with `day` greater than `known`, or
    `state.seq` if none yet (stage-4.md, "Reading what was known")."""
    for seq, day in enumerate(state.request_log):
        if day > known:
            return seq
    return state.seq


def acceptance_until(state, dep_id: str, aid: str, day: int):
    """The highest `until` of an acceptance of `(dep_id, aid)` covering `day`, or None
    (stage-4.md, "Accepted risk")."""
    covering = [a["until"] for a in state.acceptances.get((dep_id, aid), ())
               if a["from"] <= day <= a["until"]]
    return max(covering) if covering else None


def exposure_candidates(state, dep_id: str) -> set:
    """Every advisory that could ever have exposed `dep_id`: those of a package it has
    ever been reported running."""
    aids = set()
    for key in state.ran.get(dep_id, ()):
        aids |= state.by_package.get(key, set())
    return aids


def running_as_of(state, dep_id: str, moment: int, cutoff_seq=None):
    """`(day, running)` of the scan of `dep_id` effective at the end of `moment`: the
    latest-`day` scan with `day <= moment` (ties broken by acceptance order), optionally
    restricted to scans accepted before `cutoff_seq` (stage-4.md, "Late scans" /
    "Reading what was known"). `(None, {})` if none qualify."""
    best = None
    for day, running, seq in state.scan_history.get(dep_id, ()):
        if day > moment:
            continue
        if cutoff_seq is not None and seq >= cutoff_seq:
            continue
        if best is None or (day, seq) > (best[0], best[2]):
            best = (day, running, seq)
    return (best[0], best[1]) if best else (None, {})


def scan_breakpoints(state, dep_id: str, cutoff_seq=None) -> set:
    return {day for day, _, seq in state.scan_history.get(dep_id, ())
           if cutoff_seq is None or seq < cutoff_seq}


def exposure_state_at(state, dep_id: str, aid: str, moment: int, cutoff_seq=None):
    """Whether `dep_id` is exposed to `aid` at the end of `moment`: `(exposed, version,
    severity)`."""
    adv = state.advisories[aid]
    rev = advisory_revisions_as_of(adv, moment)
    if rev is None:
        return False, None, None
    ranges, severity = rev
    key = (adv["ecosystem"], adv["package"])
    _, running = running_as_of(state, dep_id, moment, cutoff_seq)
    v_text = running.get(key)
    if v_text is None:
        return False, None, severity
    v = parse_eco_version(adv["ecosystem"], v_text)
    if v is None or not any(in_range(adv["ecosystem"], v, r) for r in ranges):
        return False, v_text, severity
    return True, v_text, severity


def exposure_row_as_of(state, dep_id: str, aid: str, as_of: int, cutoff_seq=None):
    """`(opened_day, version, severity_at_as_of)` if `dep_id` is exposed to `aid` at the
    end of `as_of`, else None. Walks the breakpoints (scan days and advisory revision/
    publish/withdrawal days) up to `as_of` to find the start of the current streak."""
    exposed_now, version, severity = exposure_state_at(state, dep_id, aid, as_of, cutoff_seq)
    if not exposed_now:
        return None
    adv = state.advisories[aid]
    bps = sorted({d for d in scan_breakpoints(state, dep_id, cutoff_seq) if d <= as_of} |
                {d for d in advisory_breakpoints(adv) if d <= as_of})
    opened_day = as_of
    for d in reversed(bps):
        exposed, _, _ = exposure_state_at(state, dep_id, aid, d, cutoff_seq)
        if not exposed:
            break
        opened_day = d
    return opened_day, version, severity


def exposure_rows_historical(state, as_of: int, cutoff_seq=None) -> list:
    """Every exposure open at the end of `as_of` (optionally restricted to what was known
    by `cutoff_seq`), as `(dep_id, aid, opened_day, version, severity, via)`."""
    rows = []
    for dep_id in state.deployments:
        candidates = exposure_candidates(state, dep_id)
        if not candidates:
            continue
        _, running = running_as_of(state, dep_id, as_of, cutoff_seq)
        via_map = compute_via(state, running)
        for aid in candidates:
            found = exposure_row_as_of(state, dep_id, aid, as_of, cutoff_seq)
            if found is None:
                continue
            opened_day, version, severity = found
            adv = state.advisories[aid]
            key = (adv["ecosystem"], adv["package"])
            rows.append((dep_id, aid, opened_day, version, severity, via_map.get(key, [])))
    return rows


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
        self.release_requires: dict = {}   # (eco,pkg,version_tuple) -> [{"package","range"}]
        self.advisories: dict = {}     # each also carries "revisions": [(day, ranges|None, severity|None)],
                                        # "amended_day", "withdrawn_day" (stage-4.md)
        self.by_package: dict = {}     # (eco,pkg) -> set(advisory_id)
        self.ran: dict = {}            # dep_id -> set of (eco,pkg) ever reported running, for this dep
        self.scan_history: dict = {}   # dep_id -> [(day, {key: version_text}, seq)] (day may be out of order: late scans)
        self.deployment_snapshots: dict = {}  # dep_id -> [(day, criticality, windows)]
        self.acceptances: dict = {}    # (dep_id, advisory_id) -> [{"from":int,"until":int}]
        self.plans: dict = {}
        self.yanked: dict = {}         # (eco,pkg) -> set(original_text)
        self.frozen: dict = {}         # deployment_id -> [{"from":int,"until":int}]
        self.highest_day: int = 0
        self.as_of_floor: int = 0      # earliest day `as_of` may name (> 0 after a stage-1/2/3 import)
        self.seq: int = 0              # one more than the number of accepted mutating calls so far
        self.request_log: list = []    # day of each accepted mutating call, by acceptance order (index = seq)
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
    state.release_requires = {}
    state.advisories = {}
    state.by_package = {}
    state.ran = {}
    state.scan_history = {did: [] for did in deployments}
    state.deployment_snapshots = {did: [(0, d["criticality"], list(d["windows"]))]
                                  for did, d in deployments.items()}
    state.acceptances = {}
    state.plans = {}
    state.yanked = {}
    state.frozen = {}
    state.highest_day = 0
    state.as_of_floor = 0
    state.seq = 0
    state.request_log = []
    state.idempotency = {}


# --------------------------------------------------------------------------------------
# export / import (native stage-4, and upgrade from a stage-1/2/3 document)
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
        "release_requires": _export_requires(state),
        "advisories": {aid: _export_advisory(state, a) for aid, a in state.advisories.items()},
        "by_package": {pkg_key_str(k): sorted(ids) for k, ids in state.by_package.items()},
        "ran": {did: sorted(pkg_key_str(k) for k in keys) for did, keys in state.ran.items()},
        "scan_history": {did: [[day, {pkg_key_str(k): v for k, v in pkgs.items()}, seq]
                               for day, pkgs, seq in hist]
                         for did, hist in state.scan_history.items()},
        "deployment_snapshots": {did: [list(s) for s in snaps]
                                 for did, snaps in state.deployment_snapshots.items()},
        "acceptances": {f"{d}/{a}": list(accs) for (d, a), accs in state.acceptances.items()},
        "plans": {str(day): plan for day, plan in state.plans.items()},
        "yanked": {pkg_key_str(k): sorted(texts) for k, texts in state.yanked.items()},
        "frozen": {did: list(fs) for did, fs in state.frozen.items()},
        "highest_day": state.highest_day,
        "as_of_floor": state.as_of_floor,
        "seq": state.seq,
        "request_log": list(state.request_log),
        "idempotency": [{"identity": ident, "key": key, "record": rec}
                        for (ident, key), rec in state.idempotency.items()],
    }


def _export_requires(state: State) -> dict:
    out = {}
    for (eco, pkg, vtuple), reqs in state.release_requires.items():
        text = state.releases[(eco, pkg)][vtuple]
        out[f"{eco}/{pkg}/{text}"] = reqs
    return out


def _export_advisory(state: State, adv: dict) -> dict:
    out = {k: v for k, v in adv.items() if k != "revisions"}
    out["revisions"] = [list(r) for r in adv["revisions"]]
    return out


def _import_advisory(raw: dict, ecosystem_override=None) -> dict:
    adv = dict(raw)
    if ecosystem_override is not None:
        adv["ecosystem"] = ecosystem_override
    adv.setdefault("amended_day", None)
    adv.setdefault("withdrawn_day", None)
    adv.setdefault("exploited_flag_day", adv.get("exploited_day"))
    revisions = raw.get("revisions")
    if revisions:
        adv["revisions"] = [tuple(r) for r in revisions]
    else:
        adv["revisions"] = [(adv["published_day"], adv["ranges"], adv["severity"])]
    return adv


def do_import(state: State, doc: dict):
    if not isinstance(doc, dict):
        raise ApiError(422, "validation_failed", "not a document this service produced")
    fmt = doc.get("_format")
    if fmt == OLD_FORMAT_MARKER:
        _do_import_upgrade(state, doc, from_stage=1)
        return
    if fmt == STAGE2_FORMAT_MARKER:
        _do_import_upgrade(state, doc, from_stage=2)
        return
    if fmt == STAGE3_FORMAT_MARKER:
        _do_import_upgrade(state, doc, from_stage=3)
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
        release_requires = {}
        for ks, reqs in doc.get("release_requires", {}).items():
            eco, pkg, text = ks.split("/", 2)
            vt = parse_eco_version(eco, text)
            if vt is None:
                raise ValueError(f"bad release version {text!r}")
            release_requires[(eco, pkg, vt)] = [dict(r) for r in reqs]
        advisories = {k: _import_advisory(v) for k, v in doc["advisories"].items()}
        by_package = {pkg_key_parse(ks): set(ids) for ks, ids in doc["by_package"].items()}
        ran = {did: {pkg_key_parse(ks) for ks in keys} for did, keys in doc.get("ran", {}).items()}
        scan_history = {}
        for did, hist in doc.get("scan_history", {}).items():
            scan_history[did] = [(day, {pkg_key_parse(ks): v for ks, v in pkgs.items()}, seq)
                                 for day, pkgs, seq in hist]
        deployment_snapshots = {did: [tuple(s) for s in snaps]
                                for did, snaps in doc.get("deployment_snapshots", {}).items()}
        acceptances = {}
        for key, accs in doc.get("acceptances", {}).items():
            d_id, a_id = key.split("/", 1)
            acceptances[(d_id, a_id)] = [dict(a) for a in accs]
        plans = {int(k): v for k, v in doc["plans"].items()}
        yanked = {pkg_key_parse(ks): set(texts) for ks, texts in doc.get("yanked", {}).items()}
        frozen = {did: list(fs) for did, fs in doc.get("frozen", {}).items()}
        highest_day = int(doc["highest_day"])
        as_of_floor = int(doc.get("as_of_floor", 0))
        seq = int(doc.get("seq", 0))
        request_log = list(doc.get("request_log", []))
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
    state.release_requires = release_requires
    state.advisories = advisories
    state.by_package = by_package
    state.ran = ran
    state.scan_history = scan_history
    state.deployment_snapshots = deployment_snapshots
    state.acceptances = acceptances
    state.plans = plans
    state.yanked = yanked
    state.frozen = frozen
    state.highest_day = highest_day
    state.as_of_floor = as_of_floor
    state.seq = seq
    state.request_log = request_log
    state.idempotency = idempotency


def _do_import_upgrade(state: State, doc: dict, from_stage: int):
    """Take over a stage-1, stage-2 or stage-3 export: every package becomes (or stays)
    what it was, no advisory was ever amended or withdrawn, there are no acceptances, and
    history before the import is not readable — `as_of` (and `known`) must be at least the
    import's highest day from here on (stage-3.md / stage-4.md, "Upgrades")."""
    try:
        teams = {k: {"team_id": v["team_id"], "token": v["token"]} for k, v in doc["teams"].items()}
        deployments = {}
        for k, v in doc["deployments"].items():
            if from_stage == 1:
                packages = {("plain", pkg): ver for pkg, ver in v["packages"].items()}
            else:
                packages = {pkg_key_parse(ks): vv for ks, vv in v["packages"].items()}
            deployments[k] = {"deployment_id": v["deployment_id"], "team_id": v["team_id"],
                              "criticality": v["criticality"], "windows": list(v["windows"]),
                              "packages": packages, "last_scan_day": v["last_scan_day"]}
        tokens = {k: dict(v) for k, v in doc["tokens"].items()}
        ever_tokens = set(doc["ever_tokens"])
        releases = {}
        for ks, texts in doc["releases"].items():
            key = ("plain", ks) if from_stage == 1 else pkg_key_parse(ks)
            table = {}
            for text in texts:
                vt = parse_eco_version(key[0], text)
                if vt is None:
                    raise ValueError(f"bad release version {text!r}")
                table[vt] = text
            releases[key] = table
        release_requires = {}
        if from_stage == 3:
            for ks, reqs in doc.get("release_requires", {}).items():
                eco, pkg, text = ks.split("/", 2)
                vt = parse_eco_version(eco, text)
                if vt is None:
                    raise ValueError(f"bad release version {text!r}")
                release_requires[(eco, pkg, vt)] = [dict(r) for r in reqs]
        advisories = {aid: _import_advisory(a, "plain" if from_stage == 1 else None)
                      for aid, a in doc["advisories"].items()}
        if from_stage == 1:
            by_package = {("plain", pkg): set(ids) for pkg, ids in doc["by_package"].items()}
        else:
            by_package = {pkg_key_parse(ks): set(ids) for ks, ids in doc["by_package"].items()}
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
    state.release_requires = release_requires
    state.advisories = advisories
    state.by_package = by_package
    state.ran = {did: set(d["packages"]) for did, d in deployments.items()}
    state.scan_history = {did: [(highest_day, dict(d["packages"]), 0)]
                          for did, d in deployments.items()}
    state.deployment_snapshots = {did: [(highest_day, d["criticality"], list(d["windows"]))]
                                  for did, d in deployments.items()}
    state.acceptances = {}
    state.plans = plans
    state.yanked = {}
    state.frozen = {}
    state.highest_day = highest_day
    state.as_of_floor = highest_day
    state.seq = 1
    state.request_log = [highest_day]
    state.idempotency = idempotency


# --------------------------------------------------------------------------------------
# per-endpoint body validation
# --------------------------------------------------------------------------------------

def validate_requires(eco, package, body):
    raw = body.get("requires")
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > 10:
        raise ApiError(422, "validation_failed", "requires must hold at most 10 entries")
    requires, seen = [], set()
    for r in raw:
        check_keys(r, {"package", "range"}, where="requires[]")
        target = require_package(r)
        if target == package:
            raise ApiError(422, "validation_failed", "a release cannot require itself")
        if target in seen:
            raise ApiError(422, "validation_failed", "a package is named at most once in requires")
        seen.add(target)
        rng = r.get("range")
        check_keys(rng, {"introduced", "fixed"}, where="requires[].range")
        intro, fixed = rng.get("introduced"), rng.get("fixed")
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
        requires.append({"package": target, "range": {"introduced": intro, "fixed": fixed}})
    return requires


def validate_releases(body):
    check_keys(body, {"ecosystem", "package", "version", "day", "requires"})
    eco = require_ecosystem(body)
    package = require_package(body)
    version_text, _ = require_eco_version(eco, body)
    day = require_int(body, "day", lo=0)
    requires = validate_requires(eco, package, body)
    return {"ecosystem": eco, "package": package, "version": version_text, "day": day,
            "requires": requires}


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
    check_keys(body, {"day", "since"})
    day = require_int(body, "day", lo=0)
    out = {"day": day}
    if "since" in body:
        out["since"] = require_int(body, "since", 0, day)
    return out


def validate_amendments(body):
    check_keys(body, {"day", "ranges", "severity"})
    day = require_int(body, "day", lo=0)
    if "ranges" not in body and "severity" not in body:
        raise ApiError(422, "validation_failed", "need ranges or severity")
    out = {"day": day}
    if "severity" in body:
        out["severity"] = require_int(body, "severity", 0, 100)
    if "ranges" in body:
        # the ecosystem isn't known at this layer (needs the advisory's own); validated
        # against it in business logic, structurally here only.
        raw_ranges = body["ranges"]
        if not isinstance(raw_ranges, list) or not 1 <= len(raw_ranges) <= 10:
            raise ApiError(422, "validation_failed", "ranges must hold 1 to 10 entries")
        ranges = []
        for r in raw_ranges:
            check_keys(r, {"introduced", "fixed"}, where="ranges[]")
            intro, fixed = r.get("introduced"), r.get("fixed")
            if intro is not None and not isinstance(intro, str):
                raise ApiError(422, "validation_failed", "bad introduced version")
            if fixed is not None and not isinstance(fixed, str):
                raise ApiError(422, "validation_failed", "bad fixed version")
            ranges.append({"introduced": intro, "fixed": fixed})
        out["ranges"] = ranges
    return out


def validate_withdrawal(body):
    check_keys(body, {"day"})
    return {"day": require_int(body, "day", lo=0)}


def validate_acceptances(body):
    check_keys(body, {"deployment_id", "advisory_id", "until", "day"})
    deployment_id = require_str(body, "deployment_id", regex=ID_RE)
    advisory_id = require_str(body, "advisory_id", regex=ID_RE)
    day = require_int(body, "day", lo=0)
    until = require_int(body, "until", lo=day)
    return {"deployment_id": deployment_id, "advisory_id": advisory_id, "day": day, "until": until}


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

def biz_releases(state: State, ident, path_args, body, seq):
    key = (body["ecosystem"], body["package"])
    vtuple = parse_eco_version(body["ecosystem"], body["version"])
    table = state.releases.setdefault(key, {})
    if vtuple in table:
        raise ApiError(409, "already_released")
    table[vtuple] = body["version"]
    state.release_requires[(key[0], key[1], vtuple)] = body["requires"]
    return 201, {"release": {"ecosystem": body["ecosystem"], "package": body["package"],
                             "version": body["version"], "day": body["day"],
                             "requires": body["requires"]}}


def biz_advisories(state: State, ident, path_args, body, seq):
    aid = body["advisory_id"]
    if aid in state.advisories:
        raise ApiError(409, "already_exists")
    eco, package, ranges, severity, day = (body["ecosystem"], body["package"], body["ranges"],
                                           body["severity"], body["day"])
    advisory = {"advisory_id": aid, "ecosystem": eco, "package": package, "ranges": ranges,
                "severity": severity, "likelihood": body["likelihood"], "published_day": day,
                "exploited_day": None, "exploited_flag_day": None, "amended_day": None,
                "withdrawn_day": None, "revisions": [(day, ranges, severity)]}
    state.advisories[aid] = advisory
    state.by_package.setdefault((eco, package), set()).add(aid)
    return 201, {"advisory": advisory_view(advisory)}


def require_not_withdrawn(adv: dict):
    if adv["withdrawn_day"] is not None:
        raise ApiError(409, "withdrawn")


def biz_exploited(state: State, ident, path_args, body, seq):
    adv = state.advisories[path_args["advisory_id"]]
    require_not_withdrawn(adv)
    if adv["exploited_day"] is not None:
        raise ApiError(409, "already_exploited")
    since = body.get("since")
    if since is not None and since < adv["published_day"]:
        raise ApiError(409, "before_publication")
    adv["exploited_day"] = since if since is not None else body["day"]
    adv["exploited_flag_day"] = body["day"]
    return 200, {"advisory": advisory_view(adv)}


def biz_amendments(state: State, ident, path_args, body, seq):
    adv = state.advisories[path_args["advisory_id"]]
    require_not_withdrawn(adv)
    day = body["day"]
    new_ranges = None
    if "ranges" in body:
        eco = adv["ecosystem"]
        new_ranges = []
        for r in body["ranges"]:
            intro, fixed = r["introduced"], r["fixed"]
            v_intro = parse_eco_version(eco, intro) if intro is not None else None
            v_fixed = parse_eco_version(eco, fixed) if fixed is not None else None
            if intro is not None and v_intro is None:
                raise ApiError(422, "validation_failed", "bad introduced version")
            if fixed is not None and v_fixed is None:
                raise ApiError(422, "validation_failed", "bad fixed version")
            if v_intro is not None and v_fixed is not None and not version_lt(eco, v_intro, v_fixed):
                raise ApiError(422, "validation_failed", "introduced must be older than fixed")
            new_ranges.append({"introduced": intro, "fixed": fixed})
        adv["ranges"] = new_ranges
    if "severity" in body:
        adv["severity"] = body["severity"]
    adv["amended_day"] = day
    adv["revisions"].append((day, new_ranges, body.get("severity")))
    return 200, {"advisory": advisory_view(adv)}


def biz_withdrawal(state: State, ident, path_args, body, seq):
    adv = state.advisories[path_args["advisory_id"]]
    require_not_withdrawn(adv)
    adv["withdrawn_day"] = body["day"]
    return 200, {"advisory": advisory_view(adv)}


def biz_scans(state: State, ident, path_args, body, seq):
    """Exposure existence is derived fresh from `scan_history` and advisory revisions at
    read time (see `exposure_row_as_of`), not tracked incrementally here: a scan dated
    behind the highest accepted day, even a deployment's first, can still be behind
    advisories that already exist in server time, so only a derivation keyed by moment —
    never "now" at acceptance time — gets `opened_day` right (stage-4.md, "Late scans" /
    "Exposures over time")."""
    dep_id, day, packages = path_args["deployment_id"], body["day"], body["packages"]
    for p in packages:
        key = (p["ecosystem"], p["package"])
        vtuple = parse_eco_version(p["ecosystem"], p["version"])
        if vtuple not in state.releases.get(key, {}):
            raise ApiError(409, "unknown_release")
    dep = state.deployments[dep_id]
    running = {(p["ecosystem"], p["package"]): p["version"] for p in packages}
    state.scan_history.setdefault(dep_id, []).append((day, running, seq))
    state.ran.setdefault(dep_id, set()).update(running)
    prior_days = [d for d, _, s in state.scan_history[dep_id][:-1]]
    if not prior_days or day >= max(prior_days):
        dep["packages"] = running
    dep["last_scan_day"] = max([day] + prior_days)
    return 200, {"deployment": deployment_view(dep)}


def biz_changes(state: State, ident, path_args, body, seq):
    dep = state.deployments[path_args["deployment_id"]]
    if "criticality" in body:
        dep["criticality"] = body["criticality"]
    if "windows" in body:
        dep["windows"] = body["windows"]
    state.deployment_snapshots.setdefault(path_args["deployment_id"], []).append(
        (body["day"], dep["criticality"], list(dep["windows"])))
    return 200, {"deployment": deployment_view(dep)}


def biz_tokens(state: State, ident, path_args, body, seq):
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


def biz_plans(state: State, ident, path_args, body, seq):  # pylint: disable=too-many-locals,too-many-statements
    """Builds a plan per stage-3.md's amended "A starting policy": a deployment's upgrades
    on one day are carried out together, so an upgrade — or a whole set of them for one
    deployment — is only ever added when every requirement on or of a package it moves
    holds afterwards (the amended rule 3), and a plan may stop short of its slot budget
    only once no single upgrade *and* no such set would still close something (rule 4).
    Stage-4.md: an exposure accepted on the plan's day is left off the list entirely."""
    day, slots = body["day"], body["slots"]
    if day in state.plans:
        raise ApiError(409, "already_planned")

    ranked = []
    for dep_id, aid, opened_day, _version, severity, _via in \
            exposure_rows_historical(state, state.highest_day):
        dep = state.deployments[dep_id]
        if day % 7 not in dep["windows"] or is_frozen(state, dep_id, day):
            continue
        if acceptance_until(state, dep_id, aid, day) is not None:
            continue
        adv = state.advisories[aid]
        eco, package = adv["ecosystem"], adv["package"]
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
        due = fix_by(opened_day, severity)
        weight = compute_weight(dep["criticality"], severity, adv["exploited_day"], day, due)
        ranked.append((weight, dep_id, aid, eco, package, outside))
    ranked.sort(key=lambda c: (-c[0], c[1], c[2]))

    plan_upgrades: dict = {}       # dep_id -> {(eco,pkg): version_tuple}
    used_pairs: set = set()        # (dep_id, eco, pkg)
    allocated_groups: set = set()  # (eco, pkg, version_tuple), global across deployments
    cost = 0

    def added_cost_of(items: dict) -> int:
        added, local = 0, set()
        for (eco, _pkg), v in items.items():
            if eco == "plain":
                added += 1
            else:
                group = (eco, _pkg, v)
                if group not in allocated_groups and group not in local:
                    added += 1
                    local.add(group)
        return added

    def commit(dep_id: str, items: dict):
        nonlocal cost
        cost += added_cost_of(items)
        bucket = plan_upgrades.setdefault(dep_id, {})
        for key, v in items.items():
            bucket[key] = v
            used_pairs.add((dep_id, key[0], key[1]))
            if key[0] != "plain":
                allocated_groups.add((key[0], key[1], v))

    def candidate_releases(dep: dict, key: tuple) -> list:
        eco, pkg = key
        cur_text = dep["packages"].get(key)
        if cur_text is None:
            return []
        cur_v = parse_eco_version(eco, cur_text)
        if cur_v is None:
            return []
        return [v for v in state.releases.get(key, {})
                if version_gt(eco, v, cur_v) and not is_yanked(state, eco, pkg, v)]

    def running_with(dep: dict, dep_id: str, extra: dict) -> dict:
        running = dict(dep["packages"])
        running.update({k: state.releases[k][v] for k, v in plan_upgrades.get(dep_id, {}).items()})
        running.update({k: state.releases[k][v] for k, v in extra.items()})
        return running

    def try_single(dep_id: str, key: tuple, candidates: list):
        dep = state.deployments[dep_id]
        existing = plan_upgrades.get(dep_id, {})
        for v in candidates:
            extra = {key: v}
            if cost + added_cost_of(extra) > slots:
                continue
            running = running_with(dep, dep_id, extra)
            moved = set(existing) | {key}
            if first_broken_requirement(state, running, moved) is None:
                return extra
        return None

    def search_close(dep_id: str, key: tuple, targets: list):
        """The smallest set of upgrades of `dep_id` (stage-3.md, "A starting policy": "add
        such a set with the fewest upgrades") that rule 3 allows and that moves `key` to one
        of `targets`. A breadth-first search by set size: every state of size n is tried
        before any state of size n+1, so the first state found with no broken requirement is
        of minimum size, not just the first one depth-first search happens to reach."""
        dep = state.deployments[dep_id]
        existing = plan_upgrades.get(dep_id, {})
        visited: set = set()
        queue: list = []
        for v in targets:
            root = {key: v}
            fz = frozenset(root.items())
            if fz not in visited:
                visited.add(fz)
                queue.append(root)
        head = 0
        while head < len(queue):
            chosen = queue[head]
            head += 1
            if cost + added_cost_of(chosen) > slots:
                continue
            running = running_with(dep, dep_id, chosen)
            moved = set(existing) | set(chosen)
            problem = first_broken_requirement(state, running, moved)
            if problem is None:
                return chosen
            holder, needed, rng = problem
            options = []
            if needed not in chosen and needed not in existing:
                for v in candidate_releases(dep, needed):
                    if holds_requirement(needed[0], state.releases[needed][v], rng):
                        options.append((needed, v))
            if holder not in chosen and holder not in existing:
                for v in candidate_releases(dep, holder):
                    options.append((holder, v))
            for pkg_key, v in options:
                nxt = {**chosen, pkg_key: v}
                fz = frozenset(nxt.items())
                if fz not in visited:
                    visited.add(fz)
                    queue.append(nxt)
        return None

    def walk_singles() -> bool:
        progressed = False
        while True:
            added = False
            for _, dep_id, _aid, eco, package, outside in ranked:
                pair = (dep_id, eco, package)
                if pair in used_pairs:
                    continue
                extra = try_single(dep_id, (eco, package), outside)
                if extra:
                    commit(dep_id, extra)
                    added = progressed = True
                    break
            if not added:
                return progressed

    walk_singles()
    while True:
        closed_one = False
        for _, dep_id, _aid, eco, package, outside in ranked:
            pair = (dep_id, eco, package)
            if pair in used_pairs:
                continue
            found = search_close(dep_id, (eco, package), outside)
            if found:
                commit(dep_id, found)
                closed_one = True
                break
        if not closed_one:
            break
        walk_singles()

    upgrades = []
    for dep_id, items in plan_upgrades.items():
        for (eco, pkg), v in items.items():
            upgrades.append({"deployment_id": dep_id, "ecosystem": eco, "package": pkg,
                             "version": state.releases[(eco, pkg)][v]})
    plan = {"day": day, "slots": slots, "upgrades": upgrades}
    state.plans[day] = plan
    return 201, {"plan": plan}


def biz_yanks(state: State, ident, path_args, body, seq):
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


def biz_freezes(state: State, ident, path_args, body, seq):
    dep_id = body["deployment_id"]
    dep = state.deployments.get(dep_id)
    if dep is None or (ident["kind"] == "team" and dep["team_id"] != ident["team_id"]):
        raise ApiError(404, "not_found")
    frm, until, day = body["from"], body["until"], body["day"]
    state.frozen.setdefault(dep_id, []).append({"from": frm, "until": until})
    return 201, {"freeze": {"deployment_id": dep_id, "from": frm, "until": until, "day": day}}


def biz_acceptances(state: State, ident, path_args, body, seq):
    dep_id, aid = body["deployment_id"], body["advisory_id"]
    dep = state.deployments.get(dep_id)
    if dep is None or (ident["kind"] == "team" and dep["team_id"] != ident["team_id"]):
        raise ApiError(404, "not_found")
    if aid not in state.advisories or \
            exposure_row_as_of(state, dep_id, aid, state.highest_day) is None:
        raise ApiError(409, "not_exposed")
    day, until = body["day"], body["until"]
    state.acceptances.setdefault((dep_id, aid), []).append({"from": day, "until": until})
    return 201, {"acceptance": {"deployment_id": dep_id, "advisory_id": aid, "from": day,
                                "until": until}}


BUSINESS = {
    "releases": biz_releases, "advisories": biz_advisories, "exploited": biz_exploited,
    "scans": biz_scans, "changes": biz_changes, "tokens": biz_tokens, "plans": biz_plans,
    "yanks": biz_yanks, "freezes": biz_freezes, "amendments": biz_amendments,
    "withdrawal": biz_withdrawal, "acceptances": biz_acceptances,
}

VALIDATORS = {
    "releases": validate_releases, "advisories": validate_advisories, "exploited": validate_exploited,
    "scans": validate_scans, "changes": validate_changes, "tokens": validate_tokens,
    "plans": validate_plans, "yanks": validate_yanks, "freezes": validate_freezes,
    "amendments": validate_amendments, "withdrawal": validate_withdrawal,
    "acceptances": validate_acceptances,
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
    late_allowance = LATE_SCAN_DAYS if endpoint == "scans" else 0
    if day is not None and day < state.highest_day - late_allowance:
        status, response = 409, err("stale_time")
    else:
        seq = state.seq   # a peek: only committed below if this call is genuinely accepted
        try:
            status, response = BUSINESS[endpoint](state, ident, path_args, vbody, seq)
        except ApiError as exc:
            status, response = exc.status, err(exc.code, exc.message)
    # "Accepted" (stage-1.md §3) means a 200/201 response, not merely passing stale_time:
    # a refused request must not advance seq or request_log, or it corrupts the `known`
    # cutoff (stage-4.md, "Reading what was known") with a request that never happened.
    if status in (200, 201) and day is not None:
        state.highest_day = max(state.highest_day, day)
        state.seq += 1
        state.request_log.append(day)
    state.idempotency[idk] = {"path": url_path, "body": raw_body, "status": status,
                              "response": response}
    if not replay:
        state.write_log({"op": "call", "identity": identity_str, "key": key, "url": url_path,
                         "endpoint": endpoint, "path_args": path_args, "body": raw_body})
    return status, response


# --------------------------------------------------------------------------------------
# views
# --------------------------------------------------------------------------------------

def deployment_view(dep: dict, running=None, criticality=None, windows=None,
                    last_scan_day=-1) -> dict:
    running = dep["packages"] if running is None else running
    packages = sorted(running.items(), key=lambda kv: (kv[0][0], kv[0][1]))
    return {
        "deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
        "criticality": dep["criticality"] if criticality is None else criticality,
        "windows": sorted(dep["windows"] if windows is None else windows),
        "packages": [{"ecosystem": k[0], "package": k[1], "version": v} for k, v in packages],
        "last_scan_day": dep["last_scan_day"] if last_scan_day == -1 else last_scan_day,
    }


def snapshot_as_of(state: State, dep_id: str, as_of: int):
    """`(criticality, windows)` of `dep_id` as of the end of `as_of` (stage-1.md §8)."""
    best = None
    for day, crit, windows in state.deployment_snapshots.get(dep_id, ()):
        if day <= as_of:
            best = (crit, windows)
        else:
            break
    return best


def require_as_of(state: State, qs: dict) -> int | None:
    """`as_of` (stage-3.md, "Reading the past"): validated last, after `limit` and `after`."""
    if "as_of" not in qs:
        return None
    raw = qs["as_of"][0]
    if not raw.isdigit() or not 0 <= int(raw) <= state.highest_day:
        raise ApiError(422, "validation_failed", "as_of out of range")
    as_of = int(raw)
    if as_of < state.as_of_floor:
        raise ApiError(422, "validation_failed", "as_of precedes what this service can read")
    return as_of


def require_known(state: State, qs: dict, as_of) -> int | None:
    """`known` (stage-4.md, "Reading what was known"): validated after `as_of`, which it
    requires and may not precede."""
    if "known" not in qs:
        return None
    if as_of is None:
        raise ApiError(422, "validation_failed", "known requires as_of")
    raw = qs["known"][0]
    if not raw.isdigit() or not as_of <= int(raw) <= state.highest_day:
        raise ApiError(422, "validation_failed", "known out of range")
    known = int(raw)
    if known < state.as_of_floor:
        raise ApiError(422, "validation_failed", "known precedes what this service can read")
    return known


def advisory_view(adv: dict) -> dict:
    return {
        "advisory_id": adv["advisory_id"], "ecosystem": adv["ecosystem"], "package": adv["package"],
        "ranges": adv["ranges"], "severity": adv["severity"], "likelihood": adv["likelihood"],
        "published_day": adv["published_day"], "exploited_day": adv["exploited_day"],
        "amended_day": adv["amended_day"], "withdrawn_day": adv["withdrawn_day"],
    }


# --------------------------------------------------------------------------------------
# read-only handlers
# --------------------------------------------------------------------------------------

def parse_exposures_query(state: State, qs):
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
    as_of = require_as_of(state, qs)
    known = require_known(state, qs, as_of)
    return dep_filter, limit, after, eco_filter, as_of, known


def exploited_visible(adv: dict, day: int, known) -> bool:
    """Whether `adv` should show as exploited at `day`: `exploited_day` (which `since` may
    set retroactively) at most `day`, and — for a `known` read — the flag itself must also
    already have been accepted by `known` (its own day, gated like any non-late request;
    `since` only moves what it reports, not when the service learned it)."""
    ed = adv["exploited_day"]
    if ed is None or ed > day:
        return False
    if known is not None and adv["exploited_flag_day"] > known:
        return False
    return True


def h_exposures(state: State, ident, path_args, qs):
    dep_filter, limit, after, eco_filter, as_of, known = parse_exposures_query(state, qs)
    if dep_filter is not None:
        dep = state.deployments.get(dep_filter)
        if dep is None or (ident["kind"] == "team" and dep["team_id"] != ident["team_id"]):
            raise ApiError(404, "not_found")
    day = state.highest_day if as_of is None else as_of
    cutoff_seq = compute_cutoff_seq(state, known) if known is not None else None
    rows = []
    for d_id, a_id, opened_day, version, severity, via in \
            exposure_rows_historical(state, day, cutoff_seq):
        dep, adv = state.deployments[d_id], state.advisories[a_id]
        eco, package = adv["ecosystem"], adv["package"]
        if ident["kind"] == "team" and dep["team_id"] != ident["team_id"]:
            continue
        if dep_filter is not None and d_id != dep_filter:
            continue
        if eco_filter is not None and eco != eco_filter:
            continue
        due = fix_by(opened_day, severity)
        until = acceptance_until(state, d_id, a_id, day)
        rows.append((d_id, a_id, {
            "deployment_id": d_id, "advisory_id": a_id, "ecosystem": eco, "package": package,
            "version": version, "opened_day": opened_day, "fix_by": due,
            "exploited": exploited_visible(adv, day, known),
            "overdue": until is None and day > due, "via": via, "accepted_until": until,
        }))
    rows.sort(key=lambda r: (r[0], r[1]))
    if after is not None:
        rows = [r for r in rows if (r[0], r[1]) > after]
    page = rows[:limit]
    return 200, {"exposures": [r[2] for r in page], "has_more": len(rows) > limit}


def h_summary(state: State, ident, path_args, qs):
    as_of = require_as_of(state, qs)
    known = require_known(state, qs, as_of)
    day = state.highest_day if as_of is None else as_of
    cutoff_seq = compute_cutoff_seq(state, known) if known is not None else None
    open_count = overdue = exploited_open = risk = 0
    source = [(d, a, opened_day, severity, snapshot_as_of(state, d, day)[0])
             for d, a, opened_day, _version, severity, _via
             in exposure_rows_historical(state, day, cutoff_seq)]
    for d_id, a_id, opened_day, severity, criticality in source:
        adv = state.advisories[a_id]
        due = fix_by(opened_day, severity)
        until = acceptance_until(state, d_id, a_id, day)
        open_count += 1
        exploited = exploited_visible(adv, day, known)
        if exploited:
            exploited_open += 1
        if until is not None:
            continue
        if day > due:
            overdue += 1
        risk += compute_weight(criticality, severity, adv["exploited_day"] if exploited else None,
                               day, due)
    return 200, {"day": day, "open_exposures": open_count, "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}


def h_get_deployment(state: State, ident, path_args, qs):
    dep = state.deployments[path_args["deployment_id"]]
    as_of = require_as_of(state, qs)
    if as_of is None:
        return 200, {"deployment": deployment_view(dep)}
    last_scan_day, running = running_as_of(state, dep["deployment_id"], as_of)
    crit, windows = snapshot_as_of(state, dep["deployment_id"], as_of)
    return 200, {"deployment": deployment_view(dep, running=running, criticality=crit,
                                               windows=windows, last_scan_day=last_scan_day)}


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
    ("POST", re.compile(r'^/advisories/(?P<advisory_id>[^/]+)/amendments$'), "mutate", "amendments",
     {"feed"}, validate_amendments),
    ("POST", re.compile(r'^/advisories/(?P<advisory_id>[^/]+)/withdrawal$'), "mutate", "withdrawal",
     {"feed"}, validate_withdrawal),
    ("POST", re.compile(r'^/acceptances$'), "mutate", "acceptances", {"team", "ops"},
     validate_acceptances),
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
    elif endpoint in ("exploited", "amendments", "withdrawal"):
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
    server_version = "ExposureStage4/1.0"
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
