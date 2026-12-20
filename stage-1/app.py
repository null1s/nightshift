#!/usr/bin/env python3
"""Exposure — Stage 1 HTTP service.

Implements challenges/exposure/spec/stage-1.md: tracking what deployments run, which
advisories they are exposed to, and planning upgrades within a daily slot budget.

Durability: every accepted mutating request is appended to a log file on disk (fsynced
before the response is sent), and `/_test/reset` / `/_test/import` compact that log down
to a single record. On startup the log is replayed to rebuild state exactly, so state
survives a restart even without a graceful shutdown.
"""
from __future__ import annotations

import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

VERSION_RE = re.compile(r'^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$')
PACKAGE_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,63}$')
ID_RE = re.compile(r'^[A-Za-z0-9_.:-]{1,64}$')

DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
LOG_PATH = os.path.join(DATA_DIR, "log.jsonl")
FORMAT_MARKER = "exposure-stage1-v1"

FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


# --------------------------------------------------------------------------------------
# errors
# --------------------------------------------------------------------------------------

class ApiError(Exception):
    """Carries the status and error code of a response the spec defines."""

    def __init__(self, status: int, code: str, message: str | None = None):
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message or code


def err(code: str, message: str | None = None) -> dict:
    return {"error": {"code": code, "message": message or code}}


# --------------------------------------------------------------------------------------
# primitives: versions, ranges, validation helpers
# --------------------------------------------------------------------------------------

def parse_version(text) -> tuple | None:
    if not isinstance(text, str):
        return None
    m = VERSION_RE.match(text)
    if not m:
        return None
    return tuple(int(g) for g in m.groups())


def version_str(t: tuple) -> str:
    return f"{t[0]}.{t[1]}.{t[2]}"


def require_version(text) -> tuple:
    v = parse_version(text)
    if v is None:
        raise ApiError(422, "validation_failed", "bad version")
    return v


def in_range(v: tuple, rng: dict) -> bool:
    lo = parse_version(rng["introduced"]) if rng["introduced"] is not None else None
    hi = parse_version(rng["fixed"]) if rng["fixed"] is not None else None
    if lo is not None and v < lo:
        return False
    if hi is not None and v >= hi:
        return False
    return True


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


def fix_by(opened_day: int, severity: int) -> int:
    for floor, days in FIX_BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def compute_weight(criticality: int, severity: int, exploited_day, day: int, fix_by_day: int) -> int:
    exploited = exploited_day is not None and exploited_day <= day
    late = day > fix_by_day
    return criticality * severity * (10 if exploited else 1) * (5 if late else 1)


# --------------------------------------------------------------------------------------
# state
# --------------------------------------------------------------------------------------

class State:
    def __init__(self):
        self.lock = threading.RLock()
        self.teams: dict = {}
        self.deployments: dict = {}
        self.tokens: dict = {}
        self.ever_tokens: set = set()
        self.releases: dict = {}
        self.advisories: dict = {}
        self.by_package: dict = {}
        self.exposures: dict = {}
        self.plans: dict = {}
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
            core_dispatch(self, record["identity"], record["key"], record["url"],
                          record["endpoint"], record["path_args"], record["body"], replay=True)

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
# reset / import / export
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
    state.highest_day = 0
    state.idempotency = {}


def export_document(state: State) -> dict:
    return {
        "_format": FORMAT_MARKER,
        "teams": state.teams,
        "deployments": {did: {**d, "packages": dict(d["packages"])}
                        for did, d in state.deployments.items()},
        "tokens": {tok: dict(ident) for tok, ident in state.tokens.items()},
        "ever_tokens": sorted(state.ever_tokens),
        "releases": {pkg: sorted(version_str(v) for v in vs) for pkg, vs in state.releases.items()},
        "advisories": {aid: dict(a) for aid, a in state.advisories.items()},
        "by_package": {pkg: sorted(ids) for pkg, ids in state.by_package.items()},
        "exposures": {f"{d}/{a}": dict(exp) for (d, a), exp in state.exposures.items()},
        "plans": {str(day): plan for day, plan in state.plans.items()},
        "highest_day": state.highest_day,
        "idempotency": [{"identity": ident, "key": key, "record": rec}
                        for (ident, key), rec in state.idempotency.items()],
    }


def do_import(state: State, doc: dict):
    if not isinstance(doc, dict) or doc.get("_format") != FORMAT_MARKER:
        raise ApiError(422, "validation_failed", "not a document this service produced")
    try:
        teams = {k: {"team_id": v["team_id"], "token": v["token"]} for k, v in doc["teams"].items()}
        deployments = {k: {"deployment_id": v["deployment_id"], "team_id": v["team_id"],
                           "criticality": v["criticality"], "windows": list(v["windows"]),
                           "packages": dict(v["packages"]), "last_scan_day": v["last_scan_day"]}
                       for k, v in doc["deployments"].items()}
        tokens = {k: dict(v) for k, v in doc["tokens"].items()}
        ever_tokens = set(doc["ever_tokens"])
        releases = {k: {parse_version(v) for v in vs} for k, vs in doc["releases"].items()}
        if any(None in vs for vs in releases.values()):
            raise ValueError("bad release version in document")
        advisories = {k: dict(v) for k, v in doc["advisories"].items()}
        by_package = {k: set(v) for k, v in doc["by_package"].items()}
        exposures = {}
        for key, exp in doc["exposures"].items():
            d_id, a_id = key.split("/", 1)
            exposures[(d_id, a_id)] = dict(exp)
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
    state.highest_day = highest_day
    state.idempotency = idempotency


# --------------------------------------------------------------------------------------
# per-endpoint body validation
# --------------------------------------------------------------------------------------

def validate_releases(body):
    check_keys(body, {"package", "version", "day"})
    package = require_str(body, "package")
    if not PACKAGE_RE.match(package):
        raise ApiError(422, "validation_failed", "bad package")
    version = require_str(body, "version")
    require_version(version)
    day = require_int(body, "day", lo=0)
    return {"package": package, "version": version, "day": day}


def validate_advisories(body):
    check_keys(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"})
    advisory_id = require_str(body, "advisory_id", regex=ID_RE)
    package = require_str(body, "package")
    if not PACKAGE_RE.match(package):
        raise ApiError(422, "validation_failed", "bad package")
    raw_ranges = body.get("ranges")
    if not isinstance(raw_ranges, list) or not 1 <= len(raw_ranges) <= 10:
        raise ApiError(422, "validation_failed", "ranges must hold 1 to 10 entries")
    ranges = []
    for r in raw_ranges:
        check_keys(r, {"introduced", "fixed"}, where="ranges[]")
        intro, fixed = r.get("introduced"), r.get("fixed")
        if intro is not None and parse_version(intro) is None:
            raise ApiError(422, "validation_failed", "bad introduced version")
        if fixed is not None and parse_version(fixed) is None:
            raise ApiError(422, "validation_failed", "bad fixed version")
        if intro is not None and fixed is not None and not parse_version(intro) < parse_version(fixed):
            raise ApiError(422, "validation_failed", "introduced must be older than fixed")
        ranges.append({"introduced": intro, "fixed": fixed})
    severity = require_int(body, "severity", 0, 100)
    likelihood = require_int(body, "likelihood", 0, 1000)
    day = require_int(body, "day", lo=0)
    return {"advisory_id": advisory_id, "package": package, "ranges": ranges,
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
        check_keys(p, {"package", "version"}, where="packages[]")
        pkg = require_str(p, "package")
        if not PACKAGE_RE.match(pkg):
            raise ApiError(422, "validation_failed", "bad package")
        ver = require_str(p, "version")
        require_version(ver)
        if pkg in seen:
            raise ApiError(422, "validation_failed", "package listed twice")
        seen.add(pkg)
        packages.append({"package": pkg, "version": ver})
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


# --------------------------------------------------------------------------------------
# business logic
# --------------------------------------------------------------------------------------

def biz_releases(state: State, path_args, body):
    package, version, day = body["package"], body["version"], body["day"]
    vtuple = parse_version(version)
    versions = state.releases.setdefault(package, set())
    if vtuple in versions:
        raise ApiError(409, "already_released")
    versions.add(vtuple)
    return 201, {"release": {"package": package, "version": version, "day": day}}


def biz_advisories(state: State, path_args, body):
    aid = body["advisory_id"]
    if aid in state.advisories:
        raise ApiError(409, "already_exists")
    package, ranges = body["package"], body["ranges"]
    advisory = {"advisory_id": aid, "package": package, "ranges": ranges,
                "severity": body["severity"], "likelihood": body["likelihood"],
                "published_day": body["day"], "exploited_day": None}
    state.advisories[aid] = advisory
    state.by_package.setdefault(package, set()).add(aid)
    for dep in state.deployments.values():
        if package in dep["packages"]:
            v = parse_version(dep["packages"][package])
            if any(in_range(v, r) for r in ranges):
                key = (dep["deployment_id"], aid)
                if key not in state.exposures:
                    state.exposures[key] = {"package": package, "opened_day": body["day"]}
    return 201, {"advisory": dict(advisory)}


def biz_exploited(state: State, path_args, body):
    adv = state.advisories[path_args["advisory_id"]]
    if adv["exploited_day"] is not None:
        raise ApiError(409, "already_exploited")
    adv["exploited_day"] = body["day"]
    return 200, {"advisory": dict(adv)}


def recompute_deployment_exposures(state: State, dep_id: str, day: int):
    dep = state.deployments[dep_id]
    running = dep["packages"]
    candidate_aids = set()
    for p in running:
        candidate_aids |= state.by_package.get(p, set())
    for (d_id, a_id) in list(state.exposures.keys()):
        if d_id == dep_id:
            candidate_aids.add(a_id)
    for aid in candidate_aids:
        adv = state.advisories[aid]
        key = (dep_id, aid)
        v_str = running.get(adv["package"])
        exposed = v_str is not None and any(in_range(parse_version(v_str), r) for r in adv["ranges"])
        if exposed:
            if key not in state.exposures:
                state.exposures[key] = {"package": adv["package"], "opened_day": day}
        else:
            state.exposures.pop(key, None)


def biz_scans(state: State, path_args, body):
    dep_id, day, packages = path_args["deployment_id"], body["day"], body["packages"]
    for p in packages:
        if parse_version(p["version"]) not in state.releases.get(p["package"], set()):
            raise ApiError(409, "unknown_release")
    dep = state.deployments[dep_id]
    dep["packages"] = {p["package"]: p["version"] for p in packages}
    dep["last_scan_day"] = day
    recompute_deployment_exposures(state, dep_id, day)
    return 200, {"deployment": deployment_view(dep)}


def biz_changes(state: State, path_args, body):
    dep = state.deployments[path_args["deployment_id"]]
    if "criticality" in body:
        dep["criticality"] = body["criticality"]
    if "windows" in body:
        dep["windows"] = body["windows"]
    return 200, {"deployment": deployment_view(dep)}


def biz_tokens(state: State, path_args, body):
    token, day = body["token"], body["day"]
    if token in state.ever_tokens:
        raise ApiError(409, "token_taken")
    if "role" in body:
        role = body["role"]
        old = next((t for t, ident in state.tokens.items() if ident.get("kind") == role), None)
        if old is not None:
            del state.tokens[old]
        state.tokens[token] = {"kind": role}
        state.ever_tokens.add(token)
        return 200, {"token": {"role": role, "day": day}}
    team_id = body["team_id"]
    if team_id not in state.teams:
        raise ApiError(404, "not_found")
    old = next((t for t, ident in state.tokens.items()
               if ident.get("kind") == "team" and ident.get("team_id") == team_id), None)
    if old is not None:
        del state.tokens[old]
    state.tokens[token] = {"kind": "team", "team_id": team_id}
    state.ever_tokens.add(token)
    return 200, {"token": {"team_id": team_id, "day": day}}


def biz_plans(state: State, path_args, body):
    day, slots = body["day"], body["slots"]
    if day in state.plans:
        raise ApiError(409, "already_planned")
    candidates = []
    for (dep_id, aid), exp in state.exposures.items():
        dep = state.deployments[dep_id]
        if day % 7 not in dep["windows"]:
            continue
        adv = state.advisories[aid]
        cur_str = dep["packages"].get(exp["package"])
        if cur_str is None:
            continue
        cur_v = parse_version(cur_str)
        newer = sorted(v for v in state.releases.get(exp["package"], set()) if v > cur_v)
        outside = [v for v in newer if not any(in_range(v, r) for r in adv["ranges"])]
        if not outside:
            continue
        due = fix_by(exp["opened_day"], adv["severity"])
        weight = compute_weight(dep["criticality"], adv["severity"], adv["exploited_day"], day, due)
        candidates.append((weight, dep_id, aid, exp["package"], outside[0]))
    candidates.sort(key=lambda c: (-c[0], c[1], c[2]))
    upgrades, used = [], set()
    for _, dep_id, _aid, package, v in candidates:
        if len(upgrades) >= slots:
            break
        pair = (dep_id, package)
        if pair in used:
            continue
        used.add(pair)
        upgrades.append({"deployment_id": dep_id, "package": package, "version": version_str(v)})
    plan = {"day": day, "slots": slots, "upgrades": upgrades}
    state.plans[day] = plan
    return 201, {"plan": plan}


BUSINESS = {
    "releases": biz_releases, "advisories": biz_advisories, "exploited": biz_exploited,
    "scans": biz_scans, "changes": biz_changes, "tokens": biz_tokens, "plans": biz_plans,
}


# --------------------------------------------------------------------------------------
# idempotency + stale-time core
# --------------------------------------------------------------------------------------

def core_dispatch(state: State, identity_str, key, url_path, endpoint, path_args, body, replay=False):
    idk = (identity_str, key)
    existing = state.idempotency.get(idk)
    if existing is not None:
        if existing["path"] == url_path and existing["body"] == body:
            return existing["status"], existing["response"]
        return 409, err("idempotency_key_reuse")
    day = body.get("day")
    if day is not None and day < state.highest_day:
        status, response = 409, err("stale_time")
    else:
        try:
            status, response = BUSINESS[endpoint](state, path_args, body)
        except ApiError as exc:
            status, response = exc.status, err(exc.code, exc.message)
    if status in (200, 201) and day is not None:
        state.highest_day = max(state.highest_day, day)
    state.idempotency[idk] = {"path": url_path, "body": body, "status": status, "response": response}
    if not replay:
        state.write_log({"op": "call", "identity": identity_str, "key": key, "url": url_path,
                         "endpoint": endpoint, "path_args": path_args, "body": body})
    return status, response


# --------------------------------------------------------------------------------------
# views
# --------------------------------------------------------------------------------------

def deployment_view(dep: dict) -> dict:
    return {
        "deployment_id": dep["deployment_id"], "team_id": dep["team_id"],
        "criticality": dep["criticality"], "windows": sorted(dep["windows"]),
        "packages": [{"package": p, "version": v} for p, v in sorted(dep["packages"].items())],
        "last_scan_day": dep["last_scan_day"],
    }


def advisory_view(adv: dict) -> dict:
    return {
        "advisory_id": adv["advisory_id"], "package": adv["package"], "ranges": adv["ranges"],
        "severity": adv["severity"], "likelihood": adv["likelihood"],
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
    return dep_filter, limit, after


def h_exposures(state: State, ident, path_args, qs):
    dep_filter, limit, after = parse_exposures_query(qs)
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
        adv = state.advisories[a_id]
        due = fix_by(exp["opened_day"], adv["severity"])
        rows.append((d_id, a_id, {
            "deployment_id": d_id, "advisory_id": a_id, "package": exp["package"],
            "version": dep["packages"].get(exp["package"]), "opened_day": exp["opened_day"],
            "fix_by": due, "exploited": adv["exploited_day"] is not None,
            "overdue": state.highest_day > due,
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
            return core_dispatch(state, ident_str(ident), key, path, endpoint, path_args, vbody)

    raise ApiError(404, "not_found")


# --------------------------------------------------------------------------------------
# HTTP plumbing
# --------------------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "ExposureStage1/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body):
        payload = b"" if body is None else json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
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
            status, resp = handle(self.server.state, method, parts.path, qs, self.headers, raw_body)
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
