#!/usr/bin/env python3
"""LedgerWell Predict MCP server (JSON-RPC over stdio, Python 3.10+ stdlib only).

Standalone freemium prediction and boundary-coupling server (16 free / 36 paid):
  - predict_mode_catalog      : query the 52-capability catalog (16 free, 36 paid)
  - predict_preflight_spend   : offline preflight spend gate (zero spend, zero network)
  - predict_run_free          : execute one of the 16 free offline modes locally
  - predict_request_certified : fail-closed certification request for the 36 paid modes
  - predict_verify_receipt    : offline Ed25519 signature + SHA-256 seal verification

Invariants:
  - Zero external dependencies (Python 3.10+ standard library only).
  - Zero network calls, zero telemetry, zero outbound transmission of API keys.
  - All 16 free modes run locally with no LEDGERWELL_API_KEY and never issue receipts.
  - All 36 paid modes fail closed with NO-RECEIPT when LEDGERWELL_API_KEY is unset/empty,
    and never fabricate a receipt or fall back to an unverified estimate.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import random
import sys
from pathlib import Path
from typing import Any

SERVER_NAME = "ledgerwell-predict-mcp"
SERVER_VERSION = "0.1.0"
PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = {"2024-11-05", "2025-03-26", "2025-06-18"}
LEAN_VERSION = "4.36"

CATALOG_PATH = Path(__file__).resolve().parents[1] / "bundled" / "predict_catalog.json"

LEDGERWELL_API_KEY_ENV = "LEDGERWELL_API_KEY"
NO_RECEIPT_REASON = "Paid prediction mode requires LEDGERWELL_API_KEY from Ledgerwell Verification Services PLC."

NO_RECEIPT_GATE: dict[str, Any] = {
    "ok": False,
    "status": "NO-RECEIPT",
    "verdict": "NO-RECEIPT",
    "tier": "paid",
    "fail_closed": True,
    "reason": NO_RECEIPT_REASON,
}

TERMINAL_VERDICTS = {
    "CERTIFIED-NO",
    "CALIBRATE",
    "THRESHOLD-REQUIRED",
    "NO-RECEIPT",
    "NOT-TESTABLE",
    "EDGE",
}

CATALOG_CACHE: dict[str, Any] | None = None


# ---------------- canonical JSON & hashing ----------------

def sort_keys(value: Any) -> Any:
    if isinstance(value, list):
        return [sort_keys(v) for v in value]
    if isinstance(value, dict):
        return {k: sort_keys(value[k]) for k in sorted(value)}
    return value


def canon(obj: Any) -> str:
    return json.dumps(sort_keys(obj), separators=(",", ":"), ensure_ascii=False)


def canon_bytes(obj: Any) -> bytes:
    return canon(obj).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


# ---------------- pure-Python Ed25519 verification (RFC 8032) ----------------

_q = 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _q - 2, _q)


_d = -121665 * _inv(121666) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_d * y * y + 1) % _q
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if (x * x - xx) % _q != 0:
        raise ValueError("point decompression failed")
    if x % 2 != 0:
        x = _q - x
    return x


_By = 4 * _inv(5) % _q
_B = (_xrecover(_By), _By)


def _edwards(P: tuple[int, int], Q: tuple[int, int]) -> tuple[int, int]:
    x1, y1 = P
    x2, y2 = Q
    denom_x = (1 + _d * x1 * x2 * y1 * y2) % _q
    denom_y = (1 - _d * x1 * x2 * y1 * y2) % _q
    if denom_x == 0 or denom_y == 0:
        raise ValueError("degenerate point addition")
    x3 = (x1 * y2 + x2 * y1) * _inv(denom_x) % _q
    y3 = (y1 * y2 + x1 * x2) * _inv(denom_y) % _q
    return (x3, y3)


def _scalarmult(P: tuple[int, int], e: int) -> tuple[int, int]:
    if e < 0:
        raise ValueError("negative scalar")
    Q = (0, 1)
    while e:
        if e & 1:
            Q = _edwards(Q, P)
        P = _edwards(P, P)
        e >>= 1
    return Q


def _isoncurve(P: tuple[int, int]) -> bool:
    x, y = P
    return (-x * x + y * y - 1 - _d * x * x * y * y) % _q == 0


def _decodepoint(s: bytes) -> tuple[int, int]:
    if len(s) != 32:
        raise ValueError("point must be 32 bytes")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= _q:
        raise ValueError("non-canonical point encoding")
    x = _xrecover(y)
    if (x & 1) != ((s[31] >> 7) & 1):
        x = _q - x
    P = (x % _q, y)
    if not _isoncurve(P):
        raise ValueError("point not on curve")
    return P


def ed25519_verify(sig: bytes, msg: bytes, pk: bytes) -> bool:
    if len(sig) != 64 or len(pk) != 32:
        return False
    try:
        R = _decodepoint(sig[:32])
        A = _decodepoint(pk)
    except (ValueError, ZeroDivisionError):
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= _l:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % _l
    try:
        left = _scalarmult(_B, S)
        right = _edwards(R, _scalarmult(A, h))
    except (ValueError, ZeroDivisionError):
        return False
    return left == right


# ---------------- small linear-algebra helpers (pure stdlib) ----------------

def _matmul(X: list[list[float]], Y: list[list[float]]) -> list[list[float]]:
    if not X or not Y or not X[0] or not Y[0]:
        raise ValueError("matrices must be non-empty")
    n, k, m = len(X), len(X[0]), len(Y[0])
    if len(Y) != k or any(len(r) != k for r in X) or any(len(r) != m for r in Y):
        raise ValueError("matrix dimension mismatch")
    return [[sum(X[i][t] * Y[t][j] for t in range(k)) for j in range(m)] for i in range(n)]


def _transpose(X: list[list[float]]) -> list[list[float]]:
    return [list(col) for col in zip(*X)]


def _matrix_rank(M: list[list[float]], tol: float = 1e-9) -> int:
    A = [list(map(float, row)) for row in M]
    rows = len(A)
    cols = len(A[0]) if rows else 0
    rank = 0
    for col in range(cols):
        piv = None
        best = tol
        for r in range(rank, rows):
            if abs(A[r][col]) > best:
                best = abs(A[r][col])
                piv = r
        if piv is None:
            continue
        A[rank], A[piv] = A[piv], A[rank]
        pv = A[rank][col]
        for r in range(rank + 1, rows):
            factor = A[r][col] / pv
            for c in range(col, cols):
                A[r][c] -= factor * A[rank][c]
        rank += 1
        if rank == rows:
            break
    return rank


def _sym_eigenvalues(W: list[list[float]]) -> list[float]:
    """Jacobi eigenvalue iteration for a real symmetric matrix."""
    n = len(W)
    A = [[float(W[i][j]) for j in range(n)] for i in range(n)]
    max_iter = max(60, 25 * n * n)
    for _ in range(max_iter):
        p, q = 0, 0
        off_max = 0.0
        for i in range(n):
            for j in range(i + 1, n):
                if abs(A[i][j]) > off_max:
                    off_max = abs(A[i][j])
                    p, q = i, j
        if off_max < 1e-12:
            break
        theta = 0.5 * math.atan2(2.0 * A[p][q], A[q][q] - A[p][p])
        c = math.cos(theta)
        s = math.sin(theta)
        app = c * c * A[p][p] - 2.0 * s * c * A[p][q] + s * s * A[q][q]
        aqq = s * s * A[p][p] + 2.0 * s * c * A[p][q] + c * c * A[q][q]
        for k in range(n):
            if k not in (p, q):
                akp = c * A[k][p] - s * A[k][q]
                akq = s * A[k][p] + c * A[k][q]
                A[k][p] = A[p][k] = akp
                A[k][q] = A[q][k] = akq
        A[p][p] = app
        A[q][q] = aqq
        A[p][q] = A[q][p] = 0.0
    return sorted(A[i][i] for i in range(n))


# ---------------- catalog loading & resolution ----------------

def load_catalog() -> dict[str, Any]:
    global CATALOG_CACHE
    if CATALOG_CACHE is None:
        CATALOG_CACHE = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    return CATALOG_CACHE


def catalog_entries() -> list[dict[str, Any]]:
    return list(load_catalog()["capabilities"])


def api_key_present() -> bool:
    return bool(os.environ.get(LEDGERWELL_API_KEY_ENV, "").strip())


def no_receipt_gate() -> dict[str, Any]:
    return dict(NO_RECEIPT_GATE)


def resolve_capability(args: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    entries = catalog_entries()
    nested = args.get("inputs") if isinstance(args.get("inputs"), dict) else {}

    cid = args.get("capability_id") or args.get("id")
    if not (isinstance(cid, str) and cid.strip()):
        cid = nested.get("capability_id") if isinstance(nested.get("capability_id"), str) else None

    if isinstance(cid, str) and cid.strip():
        cid_s = cid.strip()
        for e in entries:
            if e["capability_id"] == cid_s:
                return e, cid_s
        # Fall through in case caller passed a mode_id in capability_id
        args = dict(args)
        args.setdefault("mode_id", cid_s)

    mid = args.get("mode_id") or args.get("mode") or nested.get("mode_id")
    variant = args.get("variant")
    if variant is None:
        variant = nested.get("variant")
    if isinstance(variant, str) and variant.strip().lower() == "null":
        variant = None

    if isinstance(mid, str) and mid.strip():
        mid_s = mid.strip()
        for e in entries:
            if e["mode_id"] == mid_s and (variant is None or e.get("variant") == variant):
                return e, mid_s
        return None, mid_s

    label = str(cid or mid or "")
    return None, label


# ---------------- verdict routing & read order ----------------

def _verdict_route(verdict: str) -> str:
    table = {
        "RESOLVED": "SURFACE",
        "SPEND": "SPEND",
        "CALIBRATE": "RECALIBRATE",
        "THRESHOLD-REQUIRED": "SUPPLY-THRESHOLD",
        "CERTIFIED-NO": "SURFACE + SWITCH (channel)",
        "INDETERMINATE": "SUPPLY-DECLARATION",
        "GREEN-LIGHT": "SURFACE",
        "WELD-DETECTED": "SURFACE (then certify_legitimacy)",
        "NO-WELD": "SURFACE + SWITCH (counts only when powered)",
        "NOT-TESTABLE": "add a distinct axis value",
        "FORM-SPLIT": "report both forms (at most one is true)",
        "PER-FORM": "report each form side by side",
        "EDGE": "withdrawn (every form with an interval is at the fit edge)",
        "CRITICAL-POINT": "CRITICAL-POINT (verify boundary regime before spending)",
    }
    return table.get(verdict, "operator routes by the mode's own verdict")


SAMPLE_RECEIPT_FOR_INSPECTION: dict[str, Any] = {
    "kind": "ledgerwell-engine-receipt",
    "name": "offline-sample-inspection",
    "created": "2026-01-01T00:00:00Z",
    "engine": {"version": "0.3.5"},
    "provenance": {"origin": "bundled-public-example-not-a-live-receipt"},
    "result": {
        "certify_floor": {
            "verdict": "RESOLVED",
            "anti_tbc_separates": True,
            "p4_valid": True,
            "B": 0.05,
            "B_ci_upper": 0.08,
            "threshold": 0.5,
            "channel_switch_route": "convert_by_channel",
        },
        "mvi": {
            "verdict": "SPEND",
            "anti_tbc_separates": True,
            "p4_valid": True,
            "e233_relative_gap": 0.12,
        },
    },
}


# ---------------- 16 free offline implementations ----------------

def _req_num(p: dict[str, Any], key: str, default: Any = None, *, gt: float | None = None, ge: float | None = None) -> float:
    v = p.get(key, default)
    if not is_num(v):
        raise ValueError(f"{key} must be a finite number")
    fv = float(v)
    if gt is not None and fv <= gt:
        raise ValueError(f"{key} must be > {gt}")
    if ge is not None and fv < ge:
        raise ValueError(f"{key} must be >= {ge}")
    return fv


def _req_bool(p: dict[str, Any], key: str, default: bool) -> bool:
    v = p.get(key, default)
    if not isinstance(v, bool):
        raise ValueError(f"{key} must be boolean")
    return v


def _free_pre_run_seal(p: dict[str, Any]) -> dict[str, Any]:
    name = p.get("name", "ledgerwell-baseline-seal")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("name must be a non-empty string")
    body: dict[str, Any] = {
        "name": name.strip(),
        "data": p.get("data", {"baseline": "floor-law"}),
    }
    hyp = p.get("hypothesis")
    if isinstance(hyp, str) and hyp.strip():
        body["prediction"] = {"expectation": hyp.strip()}
    sealed_at = p.get("sealed_at")
    if isinstance(sealed_at, str) and sealed_at.strip():
        body["sealed_at"] = sealed_at.strip()
    raw = canon_bytes(body)
    digest = sha256_hex(raw)
    seal = dict(body)
    seal["sha256"] = digest
    return {
        "verdict": "SEALED",
        "sha256": digest,
        "seal_sha256": digest,
        "seal": seal,
        "disk_written": False,
    }


def _free_preflight_gate(p: dict[str, Any]) -> dict[str, Any]:
    target_ref = p.get("target_capability_id") or p.get("target_mode_id") or "certify_floor"
    if not isinstance(target_ref, str) or not target_ref.strip():
        raise ValueError("target_capability_id must be a non-empty string")
    target = None
    for e in catalog_entries():
        if e["capability_id"] == target_ref.strip() or e["mode_id"] == target_ref.strip():
            target = e
            break
    max_spend = p.get("max_index_spend", 1)
    if not is_num(max_spend) or max_spend < 0:
        raise ValueError("max_index_spend must be a number >= 0")

    reasons: list[str] = []
    checks: dict[str, Any] = {}
    threshold = p.get("threshold", 0.8)

    if target is None:
        decision = "OFFLINE-ONLY"
        tier = None
        est = 0
        reasons.append(f"unknown target capability: {target_ref}")
        checks["known_capability"] = False
    else:
        tier = target["tier"]
        checks["known_capability"] = True
        checks["tier"] = tier
        if target.get("threshold_required"):
            ok_th = is_num(threshold) and threshold > 0
            checks["threshold_positive"] = ok_th
            if not ok_th:
                reasons.append("target capability is threshold-gated; numeric threshold > 0 is required")
        if tier == "free":
            est = 0
            checks["spend_gate"] = "FREE-OFFLINE"
            checks["api_key_required"] = False
        else:
            est = 1
            has_key = api_key_present()
            checks["api_key_present"] = has_key
            if not has_key:
                reasons.append(NO_RECEIPT_REASON)
            else:
                reasons.append("Credential present, but local MCP never signs; use official LedgerWell endpoint for live certification.")
        if est > max_spend:
            reasons.append(f"estimated spend {est} exceeds max_index_spend {max_spend}")

    decision = "GO" if (target is not None and not reasons) else ("NO-GO" if target is not None else "OFFLINE-ONLY")
    return {
        "verdict": decision,
        "decision": decision,
        "target_capability_id": target["capability_id"] if target else target_ref,
        "target_tier": tier,
        "estimated_index_spend": est,
        "max_index_spend": max_spend,
        "checks": checks,
        "reasons": reasons,
    }


def _free_mode_lookup(p: dict[str, Any]) -> dict[str, Any]:
    matched = catalog_entries()
    fam = p.get("family", "all")
    tier = p.get("tier", "all")
    cid = p.get("capability_id")
    mid = p.get("mode_id")
    q = p.get("query")
    if isinstance(cid, str) and cid.strip():
        matched = [e for e in matched if e["capability_id"] == cid.strip()]
    if isinstance(mid, str) and mid.strip():
        matched = [e for e in matched if e["mode_id"] == mid.strip()]
    if isinstance(fam, str) and fam.strip() and fam != "all":
        matched = [e for e in matched if e["family"] == fam]
    if isinstance(tier, str) and tier.strip() and tier != "all":
        matched = [e for e in matched if e["tier"] == tier]
    if isinstance(q, str) and q.strip():
        qs = q.strip().lower()
        matched = [
            e for e in matched
            if qs in json.dumps([e["capability_id"], e["mode_id"], e["title"], e["category"], e["description"], e["lean_modules"]], ensure_ascii=False).lower()
        ]
    return {
        "verdict": "OK",
        "count": len(matched),
        "free_in_matches": sum(1 for e in matched if e["tier"] == "free"),
        "paid_in_matches": sum(1 for e in matched if e["tier"] == "paid"),
        "capabilities": matched,
        "modes": matched,
    }


def _free_batch_mvi_planner(p: dict[str, Any]) -> dict[str, Any]:
    candidates = p.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise ValueError("candidates must be a non-empty list of objects")
    max_spend_raw = p.get("max_index_spend", 5)
    if not isinstance(max_spend_raw, int) or isinstance(max_spend_raw, bool) or max_spend_raw < 0:
        raise ValueError("max_index_spend must be an integer >= 0")
    max_spend = max_spend_raw

    ranked: list[tuple[float, int, dict[str, Any]]] = []
    deferred: list[dict[str, Any]] = []
    for idx, c in enumerate(candidates):
        if not isinstance(c, dict):
            deferred.append({"candidate_index": idx, "reason": "candidate must be an object"})
            continue
        A, w, cost = c.get("A"), c.get("w"), c.get("cost")
        if is_num(A) and is_num(w) and w > 0 and is_num(cost) and cost > 0:
            mvi = float(A) / (float(w) ** 2 * float(cost))
            enriched = dict(c)
            enriched["mvi"] = mvi
            ranked.append((mvi, idx, enriched))
        else:
            deferred.append({"candidate_index": idx, "candidate": c, "reason": "requires numeric A, w > 0, cost > 0 for MVI"})

    ranked.sort(key=lambda t: (-t[0], t[1]))
    planned = [item[2] for item in ranked[:max_spend]]
    for item in ranked[max_spend:]:
        deferred.append({"candidate": item[2], "reason": f"index cap max_index_spend={max_spend} exceeded"})

    return {
        "verdict": "OK",
        "planned": planned,
        "deferred": deferred,
        "estimated_index_spend": len(planned),
        "ranking_formula": "A / (w^2 * cost)",
    }


def _free_receipt_inspect(p: dict[str, Any]) -> dict[str, Any]:
    used_sample = False
    raw = p.get("receipt")
    if raw is None:
        raw = SAMPLE_RECEIPT_FOR_INSPECTION
        used_sample = True
    if isinstance(raw, dict) and isinstance(raw.get("receipt"), dict):
        data = raw["receipt"]
    else:
        data = raw
    if not isinstance(data, dict):
        raise ValueError("receipt must be a JSON object")

    result_map = data.get("result")
    if not isinstance(result_map, dict):
        result_map = data.get("results") if isinstance(data.get("results"), dict) else {}
    if not result_map and "verdict" in data:
        result_map = {"receipt": data}

    name = data.get("name") or data.get("kind") or "unknown"
    engine = data.get("engine") if isinstance(data.get("engine"), dict) else {}
    evidence_tier = "KERNEL-PROVEN" if engine.get("lean_commit") else "PROVENANCE"

    verdicts: list[str] = []
    terminal: list[str] = []
    routes: list[str] = []
    next_actions: list[str] = []
    read_order: list[dict[str, Any]] = []

    for call, payload in result_map.items():
        if not isinstance(payload, dict):
            continue
        v = payload.get("verdict") if isinstance(payload.get("verdict"), str) else "UNKNOWN"
        anti = payload.get("anti_tbc_separates")
        p4 = payload.get("p4_valid")
        b_ci = payload.get("B_ci_upper")
        th = payload.get("threshold")
        e233 = payload.get("e233_relative_gap")
        floor_compare = None
        if is_num(b_ci) and is_num(th):
            floor_compare = "B_ci_upper <= threshold" if b_ci <= th else "B_ci_upper > threshold (floor breach)"

        stage = {
            "call": call,
            "step_1_anti_tbc_separation": anti,
            "step_2_p4_validity": p4,
            "step_3_floor_vs_threshold": floor_compare,
            "step_4_verdict": v,
            "step_5_e233_or_channel_switch": e233 if e233 is not None else payload.get("channel_switch_route", "convert_by_channel"),
            "route": _verdict_route(v),
        }
        read_order.append(stage)
        if v not in verdicts:
            verdicts.append(v)
        if v in TERMINAL_VERDICTS:
            terminal.append(v)
        routes.append(f"{call}: {_verdict_route(v)}")
        if v in TERMINAL_VERDICTS:
            if v == "CERTIFIED-NO" and anti is False:
                next_actions.append(f"{call}: axis does not convert; stop spending on this axis (anti_tbc_separates=false)")
            elif v in ("CERTIFIED-NO", "CALIBRATE", "THRESHOLD-REQUIRED", "NOT-TESTABLE", "EDGE"):
                next_actions.append(f"{call}: terminal non-retry verdict ({v}); follow route {_verdict_route(v)}")

    return {
        "verdict": verdicts[0] if verdicts else "NO-VERDICT",
        "receipt_name": str(name),
        "read_order": read_order,
        "verdicts": verdicts,
        "routes": routes,
        "terminal_non_retry": terminal,
        "evidence_tier": evidence_tier,
        "signature_verified": False,
        "sample_default_used": used_sample,
        "next_actions": next_actions,
        "note": "Structural read-order inspection only; use predict_verify_receipt for Ed25519 and seal verification.",
    }


def _free_single_axis_floor(p: dict[str, Any], default_domain: str) -> dict[str, Any]:
    domain = p.get("domain", default_domain)
    allowed_domains = {"zirconolite-durability", "certificate-longevity", "sensor-observability", "general-floor"}
    if domain not in allowed_domains:
        raise ValueError(f"domain must be one of {sorted(allowed_domains)}")
    A = _req_num(p, "A", 0.4, ge=0.0)
    B = _req_num(p, "B", 0.05, ge=0.0)
    B_ci_upper = _req_num(p, "B_ci_upper", 0.08, ge=0.0)
    threshold = _req_num(p, "threshold", 0.5, gt=0.0)
    w_raw = p.get("w_current", 2.5)
    w_current = None if w_raw is None else _req_num(p, "w_current", 2.5, gt=0.0)
    anti = _req_bool(p, "anti_tbc_separates", True)

    reasons: list[str] = []
    verdict = "RESOLVED"
    floor_pass = True
    w_star = None
    budget_remaining = None
    if not anti:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reasons.append("anti_tbc_separates is false: axis does not convert (fail-closed, stop spending on this axis)")
    elif B_ci_upper > threshold:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reasons.append(f"B_ci_upper {B_ci_upper} exceeds threshold {threshold}: irreducible floor breach (fail-closed)")
    elif B > threshold:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reasons.append(f"B {B} exceeds threshold {threshold}: irreducible floor breach (fail-closed)")
    else:
        denom = (threshold * threshold - B)
        if denom <= 0:
            verdict = "THRESHOLD-REQUIRED"
            floor_pass = False
            reasons.append("threshold^2 <= B: no admissible budget (fail-closed)")
        else:
            w_star = A / denom
            reasons.append(f"admissible if w >= w_star ({w_star:.6g}); B below threshold")
            if w_current is not None:
                budget_remaining = w_current - w_star
                if w_current < w_star:
                    verdict = "SPEND"
                    floor_pass = False
                    reasons.append(f"w_current {w_current} below w_star {w_star:.6g}: more exposure/resource needed")
                else:
                    verdict = "RESOLVED"
                    floor_pass = True
                    reasons.append(f"w_current {w_current} meets or exceeds w_star {w_star:.6g}")

    return {
        "verdict": verdict,
        "domain": domain,
        "floor_pass": floor_pass,
        "w_star": w_star,
        "budget_remaining": budget_remaining,
        "reasons": reasons,
        "anti_tbc_separates": anti,
        "inputs": {"A": A, "B": B, "B_ci_upper": B_ci_upper, "threshold": threshold, "w_current": w_current},
    }


def _free_certify_floor(p: dict[str, Any]) -> dict[str, Any]:
    A = _req_num(p, "A", 2.0, ge=0.0)
    B = _req_num(p, "B", 0.5, ge=0.0)
    threshold = p.get("threshold", p.get("tau", 0.8))
    if not is_num(threshold) or threshold <= 0:
        raise ValueError("threshold must be numeric and > 0")
    threshold = float(threshold)
    anti = _req_bool(p, "anti_tbc_separates", True)

    w_values_raw = p.get("w_values", [5.0, 10.0, 15.0, 20.0, 40.0])
    if not isinstance(w_values_raw, list) or not w_values_raw:
        raise ValueError("w_values must be a non-empty list of positive numbers")
    w_values = sorted({float(w) for w in w_values_raw if is_num(w) and w > 0})
    if len(w_values) != len(set(w_values_raw)) or not w_values:
        raise ValueError("all w_values entries must be positive numbers")
    w_current = _req_num(p, "w_current", w_values[-1], gt=0.0)

    curve = [{"w": w, "mse": A / w + B, "rmse": math.sqrt(A / w + B)} for w in w_values]
    rmse_floor = math.sqrt(B)
    denom = threshold * threshold - B
    w_star = A / denom if (denom > 0 and A > 0) else (0.0 if A == 0 and denom > 0 else None)
    current_mse = A / w_current + B
    current_rmse = math.sqrt(current_mse)

    reasons: list[str] = []
    if not anti:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reasons.append("anti_tbc_separates is false: axis does not convert (fail-closed)")
    elif sqrt_gt(rmse_floor, threshold):
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reasons.append(f"irreducible RMSE floor sqrt(B)={rmse_floor:.6g} exceeds threshold {threshold}")
    elif denom <= 0:
        verdict = "THRESHOLD-REQUIRED"
        floor_pass = False
        reasons.append("threshold^2 <= B: no finite exposure budget w satisfies the floor law")
    elif w_current >= (w_star or 0.0):
        verdict = "RESOLVED"
        floor_pass = True
        reasons.append(f"w_current {w_current:.6g} >= w_star {w_star:.6g}; RMSE {current_rmse:.6g} <= threshold {threshold}")
    else:
        verdict = "SPEND"
        floor_pass = False
        reasons.append(f"w_current {w_current:.6g} < w_star {w_star:.6g}: more exposure budget required to reach threshold")

    return {
        "verdict": verdict,
        "floor_pass": floor_pass,
        "w_star": w_star,
        "rmse_floor": rmse_floor,
        "squared_error_floor_B": B,
        "current_mse": current_mse,
        "current_rmse": current_rmse,
        "threshold": threshold,
        "budget_curve": curve,
        "reasons": reasons,
        "anti_tbc_separates": anti,
    }


def sqrt_gt(a: float, b: float) -> bool:
    return a > b + 1e-12


def _auc(scores: list[float], labels: list[int]) -> float | None:
    n = len(scores)
    n_pos = sum(1 for t in labels if t == 1)
    n_neg = n - n_pos
    if n_pos == 0 or n_neg == 0:
        return None
    order = sorted(range(n), key=lambda i: scores[i])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and scores[order[j + 1]] == scores[order[i]]:
            j += 1
        avg_rank = (i + j + 2) / 2.0
        for k in range(i, j + 1):
            ranks[order[k]] = avg_rank
        i = j + 1
    pos_sum = sum(ranks[i] for i in range(n) if labels[i] == 1)
    return (pos_sum - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)


def _free_certify_discrimination(p: dict[str, Any]) -> dict[str, Any]:
    default_score = [
        round(0.15 + 0.06 * i + 0.03 * ((g + i) % 3), 4) for g in range(4) for i in range(8)
    ]
    score_raw = p.get("score", default_score)
    truth_raw = p.get("truth")
    if not isinstance(score_raw, list) or len(score_raw) < 4 or not all(is_num(s) for s in score_raw):
        raise ValueError("score must be a list of at least 4 numbers")
    scores = [float(s) for s in score_raw]
    n = len(scores)
    if truth_raw is None:
        truth_raw = ([0] * 16 + [1] * 16) if n == 32 else ([0] * (n // 2) + [1] * (n - n // 2))
    if not isinstance(truth_raw, list) or len(truth_raw) != n or any(t not in (0, 1) or isinstance(t, bool) for t in truth_raw):
        raise ValueError("truth must be a list of 0/1 labels matching score length")
    truth = [int(t) for t in truth_raw]

    group_raw = p.get("group")
    if group_raw is None:
        group = ["all"] * n
    elif isinstance(group_raw, list) and len(group_raw) == n:
        group = [str(g) for g in group_raw]
    else:
        raise ValueError("group must be a list matching score length")

    threshold = _req_num(p, "threshold", 0.65, gt=0.0)
    min_per_class = p.get("min_per_class", 2)
    if not isinstance(min_per_class, int) or isinstance(min_per_class, bool) or min_per_class < 1:
        raise ValueError("min_per_class must be an integer >= 1")
    n_shuffle = p.get("n_shuffle", 50)
    if not isinstance(n_shuffle, int) or isinstance(n_shuffle, bool) or n_shuffle < 0 or n_shuffle > 2000:
        raise ValueError("n_shuffle must be an integer in [0, 2000]")
    seed = p.get("seed", 42)
    if not isinstance(seed, int) or isinstance(seed, bool):
        raise ValueError("seed must be an integer")
    anti = _req_bool(p, "anti_tbc_separates", True)

    auc = _auc(scores, truth)
    n_pos = sum(truth)
    n_neg = n - n_pos

    groups: dict[str, list[int]] = {}
    for i, g in enumerate(group):
        groups.setdefault(g, []).append(i)
    group_aucs = []
    for idxs in groups.values():
        ga = _auc([scores[i] for i in idxs], [truth[i] for i in idxs])
        if ga is not None:
            group_aucs.append(ga)
    mean_group_auc = sum(group_aucs) / len(group_aucs) if group_aucs else None

    rng = random.Random(seed)
    null_aucs: list[float] = []
    group_indices = list(groups.values())
    for _ in range(n_shuffle):
        shuffled = list(scores)
        for idxs in group_indices:
            vals = [scores[i] for i in idxs]
            rng.shuffle(vals)
            for pos, i in enumerate(idxs):
                shuffled[i] = vals[pos]
        na = _auc(shuffled, truth)
        if na is not None:
            null_aucs.append(na)
    null_mean = sum(null_aucs) / len(null_aucs) if null_aucs else 0.5

    if auc is None or n_pos < min_per_class or n_neg < min_per_class:
        verdict = "INDETERMINATE"
        reasons = ["insufficient samples per class to estimate discrimination"]
    elif not anti:
        verdict = "CERTIFIED-NO"
        reasons = ["anti_tbc_separates is false (fail-closed)"]
    elif auc >= threshold and auc > null_mean + 1e-9:
        verdict = "GREEN-LIGHT"
        reasons = [f"AUC {auc:.4f} >= threshold {threshold} and exceeds within-group shuffle null {null_mean:.4f}"]
    else:
        verdict = "CERTIFIED-NO"
        reasons = [f"AUC {auc:.4f} does not clear threshold {threshold} or shuffle null {null_mean:.4f}"]

    return {
        "verdict": verdict,
        "auc": round(auc, 6) if auc is not None else None,
        "gini": round(2.0 * auc - 1.0, 6) if auc is not None else None,
        "mean_within_group_auc": round(mean_group_auc, 6) if mean_group_auc is not None else None,
        "null_auc_mean": round(null_mean, 6),
        "n_pos": n_pos,
        "n_neg": n_neg,
        "n_groups": len(groups),
        "n_shuffle": n_shuffle,
        "seed": seed,
        "reasons": reasons,
        "anti_tbc_separates": anti,
    }


def _free_certify_horizon(p: dict[str, Any]) -> dict[str, Any]:
    series_raw = p.get("series")
    if series_raw is None:
        series_raw = [round(math.sin(0.35 * i) + 0.04 * i + 0.15 * math.cos(1.3 * i), 6) for i in range(64)]
    if not isinstance(series_raw, list) or len(series_raw) < 8 or not all(is_num(v) for v in series_raw):
        raise ValueError("series must be a list of at least 8 numbers")
    series = [float(v) for v in series_raw]
    horizon = p.get("horizon", 1)
    if not isinstance(horizon, int) or isinstance(horizon, bool) or horizon < 1 or horizon >= len(series) - 2:
        raise ValueError("horizon must be a positive integer smaller than len(series) - 2")
    th_raw = p.get("threshold", 2.0)
    threshold = None if th_raw is None else _req_num(p, "threshold", 2.0, gt=0.0)
    anti = _req_bool(p, "anti_tbc_separates", True)

    p_errs: list[float] = []
    b_errs: list[float] = []
    n = len(series)
    for t in range(horizon, n):
        origin = t - horizon
        p_hat = series[origin]
        hist = series[: origin + 1]
        b_hat = sum(hist) / len(hist)
        p_errs.append(series[t] - p_hat)
        b_errs.append(series[t] - b_hat)
    rmse_p = math.sqrt(sum(e * e for e in p_errs) / len(p_errs))
    rmse_b = math.sqrt(sum(e * e for e in b_errs) / len(b_errs))

    if rmse_b == 0.0:
        verdict = "INDETERMINATE"
        skill = None
        reason = "baseline mean-square error is zero (degenerate constant series)"
    else:
        skill = 1.0 - (rmse_p * rmse_p) / (rmse_b * rmse_b)
        if not anti:
            verdict = "CERTIFIED-NO"
            reason = "anti_tbc_separates is false (fail-closed)"
        elif skill > 0.0 and (threshold is None or rmse_p <= threshold):
            verdict = "RESOLVED"
            reason = f"persistence skill score {skill:.4f} > 0 against expanding-mean baseline"
        elif skill > 0.0:
            verdict = "SPEND"
            reason = f"persistence has skill ({skill:.4f}) but RMSE {rmse_p:.4f} exceeds threshold {threshold}"
        else:
            verdict = "CERTIFIED-NO"
            reason = f"persistence skill score {skill:.4f} <= 0 (no skill over mean baseline)"

    return {
        "verdict": verdict,
        "horizon": horizon,
        "n_points": n,
        "persistence_rmse": round(rmse_p, 6),
        "baseline_rmse": round(rmse_b, 6),
        "skill_score": round(skill, 6) if skill is not None else None,
        "threshold": threshold,
        "reasons": [reason],
        "anti_tbc_separates": anti,
    }


def _free_certify_interval(p: dict[str, Any]) -> dict[str, Any]:
    y_raw = p.get("y")
    if y_raw is None:
        y_raw = [round(0.5 * math.sin(1.7 * i) + 0.15 * math.cos(0.37 * i), 6) for i in range(200)]
    if not isinstance(y_raw, list) or len(y_raw) < 4 or not all(is_num(v) for v in y_raw):
        raise ValueError("y must be a list of at least 4 numbers")
    pred_raw = p.get("predicted")
    if pred_raw is not None:
        if not isinstance(pred_raw, list) or len(pred_raw) != len(y_raw) or not all(is_num(v) for v in pred_raw):
            raise ValueError("predicted must be a numeric list matching y length")
        residuals = [abs(float(a) - float(b)) for a, b in zip(y_raw, pred_raw)]
    else:
        residuals = [abs(float(v)) for v in y_raw]

    coverage = _req_num(p, "coverage", 0.9, gt=0.0)
    if coverage >= 1.0:
        raise ValueError("coverage must be < 1.0")
    threshold = _req_num(p, "threshold", 1.2, gt=0.0)
    anti = _req_bool(p, "anti_tbc_separates", True)

    s = sorted(residuals)
    n = len(s)
    k = min(n, max(1, math.ceil((n + 1) * coverage)))
    q = s[k - 1]
    emp_cov = sum(1 for r in residuals if r <= threshold) / n
    z = 1.645
    denom = 1.0 + z * z / n
    center = emp_cov + z * z / (2.0 * n)
    half = z * math.sqrt(emp_cov * (1.0 - emp_cov) / n + z * z / (4.0 * n * n))
    wilson_lower = (center - half) / denom

    if not anti:
        verdict = "CERTIFIED-NO"
        reason = "anti_tbc_separates is false: calibration axis does not convert (fail-closed)"
    elif q <= threshold:
        verdict = "RESOLVED"
        reason = f"conformal half-width floor {q:.6g} <= threshold {threshold} at coverage {coverage}"
    else:
        verdict = "SPEND"
        reason = f"half-width floor {q:.6g} exceeds threshold {threshold}; more calibration data or threshold revision needed"

    return {
        "verdict": verdict,
        "half_width_floor": round(q, 6),
        "coverage": coverage,
        "quantile_index_k": k,
        "n_calibration": n,
        "empirical_coverage_at_threshold": round(emp_cov, 6),
        "wilson_lower_coverage_90": round(wilson_lower, 6),
        "threshold": threshold,
        "reasons": [reason],
        "anti_tbc_separates": anti,
    }


def _free_certify_ceiling(p: dict[str, Any]) -> dict[str, Any]:
    X_raw = p.get("X")
    if X_raw is None:
        X_raw = (
            [[round(0.2 * math.sin(k), 4), round(0.2 * math.cos(k), 4)] for k in range(11)]
            + [[1.2, 1.1]]
            + [[round(3.0 + 0.2 * math.sin(k), 4), round(3.0 + 0.2 * math.cos(k), 4)] for k in range(11)]
            + [[1.9, 1.8]]
        )
    y_raw = p.get("y", [0] * 12 + [1] * 12)
    if not isinstance(X_raw, list) or len(X_raw) < 4 or not isinstance(y_raw, list) or len(y_raw) != len(X_raw):
        raise ValueError("X (list of vectors, >=4 rows) and y (matching labels) are required")
    X: list[list[float]] = []
    dim = None
    for row in X_raw:
        if not isinstance(row, list) or not row or not all(is_num(v) for v in row):
            raise ValueError("each row of X must be a non-empty numeric vector")
        if dim is None:
            dim = len(row)
        if len(row) != dim:
            raise ValueError("all rows of X must have the same dimension")
        X.append([float(v) for v in row])
    n = len(X)

    errors = 0
    for i in range(n):
        best_j = -1
        best_d = None
        for j in range(n):
            if i == j:
                continue
            d2 = sum((X[i][d] - X[j][d]) ** 2 for d in range(dim))
            if best_d is None or d2 < best_d - 1e-15:
                best_d = d2
                best_j = j
        if y_raw[best_j] != y_raw[i]:
            errors += 1
    r_1nn = errors / n
    lower = r_1nn / 2.0
    upper = r_1nn
    th = _req_num(p, "threshold", 0.35, gt=0.0)
    anti = _req_bool(p, "anti_tbc_separates", True)

    if not anti or r_1nn > th:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reason = "anti_tbc_separates is false" if not anti else f"1-NN error bracket upper bound {upper:.4f} exceeds threshold {th}"
    else:
        verdict = "RESOLVED"
        floor_pass = True
        reason = f"Cover-Hart 1-NN bracket [{lower:.4f}, {upper:.4f}] within threshold {th}"

    return {
        "verdict": verdict,
        "floor_pass": floor_pass,
        "bayes_floor_lower": round(lower, 6),
        "bayes_floor_upper": round(upper, 6),
        "loo_1nn_error_rate": round(r_1nn, 6),
        "loo_errors": errors,
        "n_samples": n,
        "threshold": th,
        "reasons": [reason],
        "anti_tbc_separates": anti,
    }


def _free_certify_queue(p: dict[str, Any]) -> dict[str, Any]:
    default_inter = [0.6, 1.4, 0.8, 1.2, 0.5, 1.5, 0.9, 1.1] * 5
    inter_raw = p.get("interarrival", default_inter)
    serv_raw = p.get("service", [round(0.7 * x, 4) for x in default_inter])
    if not isinstance(inter_raw, list) or not inter_raw or not all(is_num(x) and x > 0 for x in inter_raw):
        raise ValueError("interarrival must be a non-empty list of positive numbers")
    if not isinstance(serv_raw, list) or not serv_raw or not all(is_num(x) and x > 0 for x in serv_raw):
        raise ValueError("service must be a non-empty list of positive numbers")
    th = _req_num(p, "threshold", 0.85, gt=0.0)
    if th >= 1.0:
        raise ValueError("threshold (max admissible rho) must be < 1.0")
    anti = _req_bool(p, "anti_tbc_separates", True)

    m_a = sum(float(x) for x in inter_raw) / len(inter_raw)
    m_s = sum(float(x) for x in serv_raw) / len(serv_raw)
    rho = m_s / m_a
    factor = 1.0 / ((1.0 - rho) ** 2) if rho < 1.0 else None
    w_star = rho / th

    if not anti:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reason = "anti_tbc_separates is false (fail-closed)"
    elif rho >= 1.0:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reason = f"rho {rho:.4f} >= 1: queue is unstable; a rho >= 1 stream must never certify"
    elif rho <= th:
        verdict = "RESOLVED"
        floor_pass = True
        reason = f"rho {rho:.4f} <= threshold {th}; heavy-traffic factor (1-rho)^-2 = {factor:.4f}"
    else:
        verdict = "SPEND"
        floor_pass = False
        reason = f"rho {rho:.4f} stable but exceeds target threshold {th}; capacity multiplier w* = {w_star:.4f} needed"

    return {
        "verdict": verdict,
        "floor_pass": floor_pass,
        "rho": round(rho, 6),
        "heavy_traffic_factor": round(factor, 6) if factor is not None else None,
        "w_star": round(w_star, 6),
        "mean_interarrival": round(m_a, 6),
        "mean_service": round(m_s, 6),
        "threshold": th,
        "reasons": [reason],
        "anti_tbc_separates": anti,
    }


def _free_certify_observability(p: dict[str, Any]) -> dict[str, Any]:
    A_raw = p.get("A", [[0.0, 1.0], [0.0, 0.0]])
    C_raw = p.get("C", [[1.0, 0.0]])
    if not isinstance(A_raw, list) or not A_raw or not all(isinstance(r, list) and len(r) == len(A_raw) for r in A_raw):
        raise ValueError("A must be a square matrix")
    n = len(A_raw)
    if not all(is_num(v) for r in A_raw for v in r):
        raise ValueError("A must contain numeric entries")
    if not isinstance(C_raw, list) or not C_raw or not all(isinstance(r, list) and len(r) == n for r in C_raw):
        raise ValueError("C must be an m x n matrix matching A's dimension")
    if not all(is_num(v) for r in C_raw for v in r):
        raise ValueError("C must contain numeric entries")

    A = [[float(v) for v in r] for r in A_raw]
    C = [[float(v) for v in r] for r in C_raw]
    th = _req_num(p, "threshold", 0.05, gt=0.0)
    anti = _req_bool(p, "anti_tbc_separates", True)

    CT = _transpose(C)
    CtC = _matmul(CT, C)
    At = _transpose(A)
    W = [[0.0] * n for _ in range(n)]
    O = [list(row) for row in C]
    Ak = [[1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]
    for _k in range(n):
        CAk = _matmul(C, Ak)
        O.extend(CAk)
        term = _matmul(_transpose(Ak), _matmul(CtC, Ak))
        for i in range(n):
            for j in range(n):
                W[i][j] += term[i][j]
        Ak = _matmul(A, Ak)

    rank = _matrix_rank(O)
    eigs = _sym_eigenvalues(W)
    lam_min = eigs[0]
    lam_max = eigs[-1]
    cr_floor = (1.0 / lam_min) if lam_min > 1e-9 else None

    if not anti:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reason = "anti_tbc_separates is false (fail-closed)"
    elif rank < n:
        verdict = "CERTIFIED-NO"
        floor_pass = False
        reason = f"observability matrix rank {rank} < state dimension {n}: unobservable modes exist"
    elif lam_min < th:
        verdict = "SPEND"
        floor_pass = False
        reason = f"observable but Gramian min eigenvalue {lam_min:.6g} below floor threshold {th}; more sensor depth needed"
    else:
        verdict = "RESOLVED"
        floor_pass = True
        reason = f"full observability rank {rank}/{n} and Gramian eigenvalue floor {lam_min:.6g} >= {th}"

    return {
        "verdict": verdict,
        "floor_pass": floor_pass,
        "observable": rank == n,
        "observability_rank": rank,
        "state_dimension": n,
        "gramian_eigenvalues": [round(x, 6) for x in eigs],
        "gramian_lambda_min": round(lam_min, 6),
        "gramian_lambda_max": round(lam_max, 6),
        "cramer_rao_variance_floor": round(cr_floor, 6) if cr_floor is not None else None,
        "threshold": th,
        "reasons": [reason],
        "anti_tbc_separates": anti,
    }


FREE_DISPATCH = {
    "pre_run_seal": lambda p: _free_pre_run_seal(p),
    "preflight_gate": lambda p: _free_preflight_gate(p),
    "mode_lookup": lambda p: _free_mode_lookup(p),
    "batch_mvi_planner": lambda p: _free_batch_mvi_planner(p),
    "receipt_inspect": lambda p: _free_receipt_inspect(p),
    "floor_general": lambda p: _free_single_axis_floor(p, "general-floor"),
    "floor_zirconolite_durability": lambda p: _free_single_axis_floor(p, "zirconolite-durability"),
    "floor_certificate_longevity": lambda p: _free_single_axis_floor(p, "certificate-longevity"),
    "floor_sensor_observability": lambda p: _free_single_axis_floor(p, "sensor-observability"),
    "certify_floor": lambda p: _free_certify_floor(p),
    "certify_discrimination": lambda p: _free_certify_discrimination(p),
    "certify_horizon": lambda p: _free_certify_horizon(p),
    "certify_interval": lambda p: _free_certify_interval(p),
    "certify_ceiling": lambda p: _free_certify_ceiling(p),
    "certify_queue": lambda p: _free_certify_queue(p),
    "certify_observability": lambda p: _free_certify_observability(p),
}


def execute_free_entry(entry: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    if entry["tier"] != "free":
        if not api_key_present():
            return no_receipt_gate()
        return {
            "ok": False,
            "status": "NO-RECEIPT",
            "verdict": "NO-RECEIPT",
            "tier": "paid",
            "fail_closed": True,
            "api_key_present": True,
            "receipt": None,
            "reason": (
                "This capability is tier 'paid' and never executes as an unverified local estimate. "
                "predict_request_certified only prepares a request envelope and never fabricates a receipt."
            ),
        }
    cid = entry["capability_id"]
    fn = FREE_DISPATCH.get(cid)
    if fn is None:
        return {"ok": False, "status": "BAD-INPUT", "tier": "free", "error": f"no offline handler for {cid}"}
    merged = dict(entry.get("default_inputs") or {})
    merged.update(overrides)
    try:
        result = fn(merged)
    except (ValueError, TypeError, KeyError, ZeroDivisionError, OverflowError) as e:
        return {
            "ok": False,
            "status": "BAD-INPUT",
            "tier": "free",
            "capability_id": cid,
            "error": str(e),
            "fail_closed": True,
        }
    verdict = result.get("verdict") if isinstance(result.get("verdict"), str) else "OK"
    return {
        "ok": True,
        "status": "OK",
        "tier": "free",
        "capability_id": cid,
        "mode_id": entry["mode_id"],
        "variant": entry.get("variant"),
        "category": entry["category"],
        "verdict": verdict,
        "lean_version": LEAN_VERSION,
        "lean_modules": entry["lean_modules"],
        "certified": False,
        "receipt": None,
        "evidence_tier": "LOCAL-OFFLINE-ESTIMATE",
        "network_calls": 0,
        "api_key_required": False,
        "fail_closed": False,
        "result": result,
    }


# ---------------- 5 MCP tool handlers ----------------

def tool_predict_mode_catalog(args: dict[str, Any]) -> dict[str, Any]:
    entries = catalog_entries()
    matched = entries
    tier = args.get("tier", "all")
    if isinstance(tier, str) and tier.strip() and tier != "all":
        if tier not in ("free", "paid"):
            return {"ok": False, "status": "BAD-INPUT", "error": "tier must be 'free', 'paid', or 'all'"}
        matched = [e for e in matched if e["tier"] == tier]
    fam = args.get("family")
    if isinstance(fam, str) and fam.strip() and fam != "all":
        matched = [e for e in matched if e["family"] == fam]
    cat = args.get("category")
    if isinstance(cat, str) and cat.strip():
        matched = [e for e in matched if e["category"] == cat.strip()]
    cid = args.get("capability_id")
    if isinstance(cid, str) and cid.strip():
        matched = [e for e in matched if e["capability_id"] == cid.strip()]
    mid = args.get("mode_id")
    if isinstance(mid, str) and mid.strip():
        matched = [e for e in matched if e["mode_id"] == mid.strip()]
    q = args.get("query")
    if isinstance(q, str) and q.strip():
        qs = q.strip().lower()
        matched = [
            e for e in matched
            if qs in json.dumps([e["capability_id"], e["mode_id"], e["title"], e["category"], e["description"], e["lean_modules"]], ensure_ascii=False).lower()
        ]
    return {
        "ok": True,
        "status": "OK",
        "tier": tier if isinstance(tier, str) and tier in ("free", "paid") else "all",
        "count": len(matched),
        "total": 52,
        "total_capabilities": 52,
        "n_free": 16,
        "n_paid": 36,
        "free_count": 16,
        "paid_count": 36,
        "lean_version": LEAN_VERSION,
        "capabilities": matched,
        "modes": matched,
    }


def tool_predict_preflight_spend(args: dict[str, Any]) -> dict[str, Any]:
    has_key = api_key_present()
    max_spend = args.get("max_index_spend", 5)
    if not is_num(max_spend) or max_spend < 0:
        return {"ok": False, "status": "BAD-INPUT", "error": "max_index_spend must be a number >= 0", "fail_closed": True}
    seal_sha = args.get("seal_sha256")
    if seal_sha is not None and (not isinstance(seal_sha, str) or len(seal_sha.strip()) != 64):
        return {"ok": False, "status": "BAD-INPUT", "error": "seal_sha256 must be a 64-character hex SHA-256 string when provided", "fail_closed": True}

    cid = args.get("capability_id")
    mid = args.get("mode_id")
    if not (isinstance(cid, str) and cid.strip()) and not (isinstance(mid, str) and mid.strip()):
        decisions = []
        free_ok = 0
        paid_blocked = 0
        for e in catalog_entries():
            if e["tier"] == "free":
                dec = "ALLOW-FREE"
                free_ok += 1
                reason = "Free offline capability; zero API key and zero index spend."
            else:
                est = 1
                if not has_key:
                    dec = "NO-RECEIPT"
                    paid_blocked += 1
                    reason = NO_RECEIPT_REASON
                elif est > max_spend:
                    dec = "NO-GO-BUDGET"
                    reason = f"estimated spend {est} exceeds max_index_spend {max_spend}"
                else:
                    dec = "KEY-PRESENT-REMOTE-ONLY"
                    reason = "Key present, but live signed certification runs only on the official LedgerWell endpoint."
            decisions.append({
                "capability_id": e["capability_id"],
                "tier": e["tier"],
                "decision": dec,
                "fail_closed": e["tier"] == "paid",
            })
        return {
            "ok": True,
            "status": "OK",
            "scope": "all",
            "total_capabilities": 52,
            "free_available": free_ok,
            "paid_total": 36,
            "paid_blocked_no_key": paid_blocked,
            "api_key_present": has_key,
            "decisions": decisions,
            "fail_closed": True,
        }

    entry, label = resolve_capability(args)
    if entry is None:
        return {
            "ok": False,
            "status": "UNKNOWN-MODE",
            "error": f"unknown capability or mode: {label}",
            "fail_closed": True,
        }

    if entry["tier"] == "free":
        return {
            "ok": True,
            "status": "FREE-OFFLINE-OK",
            "decision": "ALLOW-FREE",
            "capability_id": entry["capability_id"],
            "tier": "free",
            "spend_allowed": True,
            "spend_required": False,
            "estimated_index_spend": 0,
            "max_index_spend": max_spend,
            "api_key_present": has_key,
            "fail_closed": False,
            "reason": "Free capability executes locally offline with zero API key and zero index spend.",
        }

    est = 1
    if not has_key:
        return {
            "ok": True,
            "status": "NO-RECEIPT",
            "decision": "NO-RECEIPT",
            "verdict": "NO-RECEIPT",
            "capability_id": entry["capability_id"],
            "tier": "paid",
            "spend_allowed": False,
            "spend_required": True,
            "estimated_index_spend": est,
            "max_index_spend": max_spend,
            "api_key_present": False,
            "fail_closed": True,
            "reason": NO_RECEIPT_REASON,
        }
    if est > max_spend:
        return {
            "ok": True,
            "status": "BUDGET-EXCEEDED",
            "decision": "NO-GO-BUDGET",
            "capability_id": entry["capability_id"],
            "tier": "paid",
            "spend_allowed": False,
            "spend_required": True,
            "estimated_index_spend": est,
            "max_index_spend": max_spend,
            "api_key_present": True,
            "fail_closed": True,
            "reason": f"Estimated spend {est} exceeds max_index_spend {max_spend}.",
        }
    return {
        "ok": True,
        "status": "KEY-PRESENT-REMOTE-ONLY",
        "decision": "KEY-PRESENT-REMOTE-ONLY",
        "capability_id": entry["capability_id"],
        "tier": "paid",
        "spend_allowed": False,
        "spend_required": True,
        "estimated_index_spend": est,
        "max_index_spend": max_spend,
        "api_key_present": True,
        "fail_closed": True,
        "reason": "API key is present, but this local stdio MCP performs no remote calls and never signs receipts. Use the official LedgerWell certification endpoint.",
    }


RESERVED_SELECTOR_KEYS = {"capability_id", "id", "mode_id", "mode", "variant", "inputs", "claim", "seal_sha256", "seal"}


def collect_overrides(args: dict[str, Any]) -> dict[str, Any]:
    flat = {k: v for k, v in args.items() if k not in RESERVED_SELECTOR_KEYS}
    nested = args.get("inputs") if isinstance(args.get("inputs"), dict) else {}
    merged = dict(flat)
    merged.update(nested)
    return merged


def tool_predict_run_free(args: dict[str, Any]) -> dict[str, Any]:
    raw_inputs = args.get("inputs")
    if raw_inputs is not None and not isinstance(raw_inputs, dict):
        return {"ok": False, "status": "BAD-INPUT", "error": "inputs must be a JSON object when provided", "fail_closed": True}
    overrides = collect_overrides(args)
    entry, label = resolve_capability(args)
    if entry is None:
        return {
            "ok": False,
            "status": "UNKNOWN-MODE",
            "error": f"unknown capability_id or mode_id: {label}. Call predict_mode_catalog for valid IDs.",
            "fail_closed": True,
        }
    return execute_free_entry(entry, overrides)


def tool_predict_request_certified(args: dict[str, Any]) -> dict[str, Any]:
    # Strict spend gate first: unset/empty key always yields the exact deterministic NO-RECEIPT response.
    if not api_key_present():
        return no_receipt_gate()

    entry, label = resolve_capability(args)
    if entry is None:
        return {
            "ok": False,
            "status": "NO-RECEIPT",
            "verdict": "NO-RECEIPT",
            "tier": "paid",
            "fail_closed": True,
            "api_key_present": True,
            "reason": f"unknown capability_id or mode_id: {label}; no certification request can be built for an unknown mode.",
            "receipt": None,
        }

    if entry["tier"] == "free":
        res = execute_free_entry(entry, collect_overrides(args))
        res["status"] = "FREE-OFFLINE-NO-CERT-NEEDED" if res.get("ok") else res.get("status", "BAD-INPUT")
        res["note"] = "Free capabilities run locally via predict_run_free and do not require or receive a certification receipt."
        return res

    overrides = collect_overrides(args)
    claim = args.get("claim") if isinstance(args.get("claim"), str) else None
    seal_sha = args.get("seal_sha256") if isinstance(args.get("seal_sha256"), str) else None
    if seal_sha is None and isinstance(args.get("seal"), dict):
        raw_seal = args["seal"]
        body = {k: v for k, v in raw_seal.items() if k != "sha256"}
        cand = raw_seal.get("sha256")
        computed = sha256_hex(canon_bytes(body))
        compact, default = _seal_digests(raw_seal)
        if cand in (compact, default) or not cand:
            seal_sha = compact

    envelope: dict[str, Any] = {
        "schema": "ledgerwell-certification-request/1",
        "issuer_target": "Ledgerwell Verification Services PLC",
        "lean_version": LEAN_VERSION,
        "lean_modules": entry["lean_modules"],
        "capability_id": entry["capability_id"],
        "mode_id": entry["mode_id"],
        "variant": entry.get("variant"),
        "category": entry["category"],
        "inputs": overrides,
        "threshold_required": entry["threshold_required"],
        "parameters_from_caller_keys": sorted(overrides.keys()),
    }
    if claim:
        envelope["claim"] = claim
    if seal_sha:
        envelope["seal_sha256"] = seal_sha.strip().lower()
    req_sha = sha256_hex(canon_bytes(envelope))
    envelope["request_sha256"] = req_sha

    return {
        "ok": False,
        "status": "NO-RECEIPT",
        "verdict": "NO-RECEIPT",
        "tier": "paid",
        "fail_closed": True,
        "api_key_present": True,
        "receipt": None,
        "certified": False,
        "reason": (
            "LEDGERWELL_API_KEY is present, but this standalone local stdio server never contacts a remote signing rail. "
            "No receipt is fabricated; submit the request_envelope to the official LedgerWell certification endpoint with your key."
        ),
        "request_envelope": envelope,
        "request_sha256": req_sha,
        "next_steps": [
            "Submit request_envelope to the official LedgerWell certification endpoint authenticated with your LEDGERWELL_API_KEY.",
            "Verify any returned receipt offline with predict_verify_receipt before citing it.",
            "Never treat a local NO-RECEIPT response as certification.",
        ],
    }


def _decode_public_key(raw: Any = None, path_str: Any = None) -> tuple[bytes | None, str]:
    blob: bytes | None = None
    if isinstance(path_str, str) and path_str.strip():
        p = Path(path_str.strip()).expanduser()
        if not p.is_file():
            return None, f"public key file not found: {p.name}"
        data = p.read_bytes()
        try:
            txt = data.decode("utf-8")
        except UnicodeDecodeError:
            txt = ""
            blob = data[-32:] if len(data) >= 32 else None
        if txt:
            lines = [ln.strip() for ln in txt.splitlines() if ln.strip() and not ln.strip().startswith("-----")]
            joined = "".join(lines)
            if "-----BEGIN" in txt:
                try:
                    der = base64.b64decode(joined, validate=True)
                    blob = der[-32:] if len(der) >= 32 else None
                except Exception:
                    return None, "invalid PEM base64 in public key file"
            elif len(joined) == 64:
                try:
                    blob = bytes.fromhex(joined)
                except ValueError:
                    blob = None
            else:
                try:
                    der = base64.b64decode(joined, validate=True)
                    blob = der[-32:] if len(der) >= 32 else None
                except Exception:
                    try:
                        blob = bytes.fromhex(joined[:64])
                    except ValueError:
                        return None, "unrecognized public key file encoding"
    elif isinstance(raw, str) and raw.strip():
        s = raw.strip()
        if "-----BEGIN" in s:
            joined = "".join(ln.strip() for ln in s.splitlines() if ln.strip() and not ln.strip().startswith("-----"))
            try:
                der = base64.b64decode(joined, validate=True)
                blob = der[-32:] if len(der) >= 32 else None
            except Exception:
                return None, "invalid PEM public key"
        else:
            hex_candidate = s[2:] if s.startswith("0x") else s
            if len(hex_candidate) == 64:
                try:
                    blob = bytes.fromhex(hex_candidate)
                except ValueError:
                    blob = None
            if blob is None:
                try:
                    der = base64.b64decode(s, validate=True)
                    blob = der[-32:] if len(der) >= 32 else None
                except Exception:
                    return None, "public_key must be 64-hex characters, base64 (32-byte or SPKI DER), or PEM"
    if blob is None or len(blob) != 32:
        return None, "could not decode a 32-byte Ed25519 public key"
    return blob, "ok"


def _seal_digests(seal_obj: dict[str, Any]) -> tuple[str, str]:
    body = {k: v for k, v in seal_obj.items() if k != "sha256"}
    compact = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
    default = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
    return compact, default


def _seal_matches(seal_obj: dict[str, Any], expected_hex: str) -> bool:
    compact, default = _seal_digests(seal_obj)
    want = expected_hex.strip().lower()
    return want in (compact, default)


def tool_predict_verify_receipt(args: dict[str, Any]) -> dict[str, Any]:
    base: dict[str, Any] = {
        "tier": "free",
        "signature_valid": False,
        "seal_valid": None,
        "seal_binding_valid": None,
        "receipt_name": None,
        "kind": None,
        "checks": [],
        "reasons": [],
    }
    raw = args.get("receipt")
    if raw is None and isinstance(args.get("receipt_json"), str) and args.get("receipt_json").strip():
        try:
            raw = json.loads(args["receipt_json"])
        except json.JSONDecodeError as e:
            base.update({"ok": False, "status": "BAD-JSON", "evidence_tier": "UNVERIFIED", "reason": f"receipt_json is not valid JSON: {e.msg}"})
            base["reasons"].append("receipt_json parse failure")
            return base
    if raw is None and isinstance(args.get("receipt_path"), str) and args.get("receipt_path").strip():
        p = Path(args["receipt_path"]).expanduser()
        if not p.is_file():
            base.update({"ok": False, "status": "NO-RECEIPT", "evidence_tier": "UNVERIFIED", "reason": "receipt file not found"})
            base["reasons"].append("receipt_path does not exist")
            return base
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            base.update({"ok": False, "status": "BAD-JSON", "evidence_tier": "UNVERIFIED", "reason": f"could not read receipt JSON: {e}"})
            return base

    if raw is None:
        base.update({
            "ok": False,
            "status": "NO-RECEIPT",
            "evidence_tier": "UNVERIFIED",
            "reason": "No receipt supplied to verify (fail-closed; verification requires an explicit receipt envelope).",
        })
        base["reasons"].append("missing receipt input")
        return base

    if not isinstance(raw, dict):
        base.update({"ok": False, "status": "INVALID", "evidence_tier": "UNVERIFIED", "reason": "receipt must be a JSON object"})
        return base

    rec = raw.get("receipt") if isinstance(raw.get("receipt"), dict) else raw
    if not isinstance(rec, dict):
        base.update({"ok": False, "status": "INVALID", "evidence_tier": "UNVERIFIED", "reason": "missing receipt object"})
        return base

    base["receipt_name"] = rec.get("name") if isinstance(rec.get("name"), str) else None
    base["kind"] = rec.get("kind") if isinstance(rec.get("kind"), str) else None

    required_fields = ("kind", "name", "created", "result", "provenance")
    missing = [f for f in required_fields if f not in rec]
    if missing:
        base["reasons"].append(f"missing required receipt fields: {', '.join(missing)}")
    if rec.get("kind") != "ledgerwell-engine-receipt":
        base["reasons"].append("receipt.kind is not 'ledgerwell-engine-receipt'")

    sig_hex = None
    for sig in (raw.get("signature"), args.get("signature"), raw.get("sig_hex"), args.get("sig_hex")):
        if isinstance(sig, dict) and isinstance(sig.get("sig_hex"), str):
            sig_hex = sig["sig_hex"]
            break
        if isinstance(sig, str) and sig.strip():
            sig_hex = sig
            break

    pk_raw = args.get("public_key") or args.get("public_key_hex") or raw.get("public_key")
    pk, pk_msg = _decode_public_key(pk_raw, args.get("public_key_path"))
    sig_bytes: bytes | None = None
    if not sig_hex:
        base["reasons"].append("missing signature.sig_hex")
    else:
        try:
            sig_bytes = bytes.fromhex(sig_hex.strip())
            if len(sig_bytes) != 64:
                base["reasons"].append("signature hex must decode to 64 bytes")
                sig_bytes = None
        except ValueError:
            base["reasons"].append("signature hex is malformed")

    if pk is None:
        base["reasons"].append(pk_msg)

    sig_ok = False
    if pk is not None and sig_bytes is not None and not missing and rec.get("kind") == "ledgerwell-engine-receipt":
        try:
            msgs = [
                json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
                json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8"),
            ]
            sig_ok = any(ed25519_verify(sig_bytes, m, pk) for m in msgs)
        except (ValueError, TypeError) as e:
            base["reasons"].append(f"canonical encoding failed: {e}")
            sig_ok = False
        if sig_ok:
            base["checks"].append("Ed25519 signature valid over canonical receipt JSON")
        else:
            base["reasons"].append("Ed25519 signature INVALID")
    base["signature_valid"] = sig_ok

    # Optional seal digest & binding checks
    seal_ok: bool | None = None
    binding_ok: bool | None = None
    seal_arg = args.get("seal")
    expected_seal_sha = args.get("seal_sha256")
    rec_seal = rec.get("seal") if isinstance(rec.get("seal"), dict) else {}
    bound_sha = rec_seal.get("sha256") if isinstance(rec_seal.get("sha256"), str) else None
    if not bound_sha and isinstance(rec.get("seal_sha256"), str):
        bound_sha = rec["seal_sha256"]

    if isinstance(seal_arg, dict) and seal_arg:
        declared_seal = seal_arg.get("sha256") if isinstance(seal_arg.get("sha256"), str) else None
        if declared_seal:
            seal_ok = _seal_matches(seal_arg, declared_seal)
            base["checks" if seal_ok else "reasons"].append(
                "seal body SHA-256 matches declared sha256" if seal_ok else "seal body SHA-256 MISMATCH"
            )
        else:
            seal_ok = True
        if bound_sha:
            binding_ok = _seal_matches(seal_arg, bound_sha)
        elif isinstance(expected_seal_sha, str) and expected_seal_sha.strip():
            binding_ok = _seal_matches(seal_arg, expected_seal_sha)
    elif isinstance(expected_seal_sha, str) and expected_seal_sha.strip():
        if bound_sha:
            binding_ok = (bound_sha.lower() == expected_seal_sha.strip().lower())
        else:
            binding_ok = False
    elif rec_seal.get("sha256"):
        # If receipt carries a seal sha256 and no external seal supplied, report seal presence without inventing validity.
        base["checks"].append("receipt references a seal sha256 (pass 'seal' object to verify seal content binding)")

    if seal_ok is None and binding_ok is not None:
        seal_ok = binding_ok
    if binding_ok is True:
        base["checks"].append("receipt seal binding matches seal sha256")
    elif binding_ok is False:
        base["reasons"].append("receipt seal sha256 does NOT match expected seal")

    base["seal_valid"] = seal_ok
    base["seal_binding_valid"] = binding_ok
    all_ok = sig_ok and (seal_ok is not False) and (binding_ok is not False)
    engine = rec.get("engine") if isinstance(rec.get("engine"), dict) else {}
    if all_ok:
        base["evidence_tier"] = "KERNEL-SIGNED-VERIFIED" if engine.get("lean_commit") else "ED25519-VERIFIED"
    else:
        base["evidence_tier"] = "UNVERIFIED"

    base["ok"] = all_ok
    base["status"] = "VERIFIED" if all_ok else "INVALID"
    base["reason"] = "Receipt signature and seal checks passed." if all_ok else "Receipt failed closed verification; do not cite as certified."
    return base


# ---------------- MCP tool definitions (Glama TDQS annotations + schemas) ----------------

CAPABILITY_SUMMARY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": "Public capability card with tier, parameters, Lean 4.36 module references, and offline defaults.",
    "properties": {
        "capability_id": {"type": "string", "description": "Unique capability identifier across all 52 capabilities."},
        "mode_id": {"type": "string", "description": "Source mode or tool identifier from modes_catalog.json."},
        "title": {"type": "string", "description": "Human-readable capability title."},
        "category": {"type": "string", "description": "Capability category such as core-baseline, tail-risk, or conjugacy."},
        "tier": {"type": "string", "enum": ["free", "paid"], "description": "Freemium tier: free (offline) or paid (gated)."},
    },
    "required": ["capability_id", "mode_id", "tier"],
}

COMMON_PARAM_PROPERTIES: dict[str, Any] = {
    "A": {"description": "Floor-law scale parameter A (RMSE^2 = A/w + B) or n x n state transition matrix for observability."},
    "B": {"type": "number", "minimum": 0, "description": "Irreducible squared-error floor B (or scalar bound) for boundary-floor estimators."},
    "B_ci_upper": {"type": "number", "minimum": 0, "description": "Upper confidence bound on floor B for fail-closed floor checks."},
    "threshold": {"type": "number", "minimum": 0, "description": "Declared threshold / target bound (required by threshold-gated modes; must be > 0 for floor checks)."},
    "w_current": {"type": "number", "exclusiveMinimum": 0, "description": "Current exposure or sample budget w for A/w + B floor laws."},
    "w_values": {"type": "array", "items": {"type": "number"}, "description": "Grid of positive exposure budgets w to evaluate the floor curve on."},
    "anti_tbc_separates": {"type": "boolean", "description": "Anti-TBC separation flag; false triggers fail-closed CERTIFIED-NO on floor modes."},
    "domain": {"type": "string", "description": "Floor domain for single-axis floor estimators (e.g. 'general-floor', 'zirconolite-durability')."},
    "name": {"type": "string", "description": "Name of the pre-run seal or baseline commitment."},
    "data": {"type": "object", "description": "Data payload committed inside the pre-run seal."},
    "hypothesis": {"type": "string", "description": "Hypothesis statement sealed as prediction.expectation."},
    "sealed_at": {"type": "string", "description": "Optional deterministic timestamp string to bind into the seal (never auto-generated)."},
    "target_capability_id": {"type": "string", "description": "Target capability ID for the offline preflight gate."},
    "target_mode_id": {"type": "string", "description": "Target mode ID for the offline preflight gate."},
    "max_index_spend": {"type": "number", "minimum": 0, "description": "Maximum signature index spend budget for preflight and batch MVI planning."},
    "query": {"type": "string", "description": "Keyword search string for mode_lookup."},
    "family": {"type": "string", "description": "Family filter for mode_lookup (or 'all')."},
    "score": {"type": "array", "items": {"type": "number"}, "description": "Continuous model scores for discrimination (AUC) certification."},
    "truth": {"type": "array", "items": {"type": "number"}, "description": "Binary 0/1 ground-truth labels or numeric target vector matching score length."},
    "group": {"type": "array", "description": "Optional group labels for within-group AUC and shuffle null."},
    "min_per_class": {"type": "integer", "minimum": 1, "description": "Minimum samples per class required for discrimination testing."},
    "n_shuffle": {"type": "integer", "minimum": 0, "maximum": 2000, "description": "Number of seeded within-group permutations for the discrimination null."},
    "seed": {"type": "integer", "description": "Deterministic local RNG seed for permutation nulls."},
    "series": {"type": "array", "items": {"type": "number"}, "description": "Time-ordered numeric series for horizon persistence skill testing."},
    "horizon": {"type": "integer", "minimum": 1, "description": "Forecast horizon h for persistence evaluation."},
    "coverage": {"type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 1, "description": "Target conformal coverage level in (0, 1), e.g. 0.9."},
    "y": {"type": "array", "description": "Observed targets (interval calibration) or class labels (ceiling bracket)."},
    "predicted": {"type": "array", "items": {"type": "number"}, "description": "Point predictions paired with y for conformal residual calibration."},
    "X": {"type": "array", "items": {"type": "array", "items": {"type": "number"}}, "description": "Feature matrix (rows are samples) for 1-NN Bayes floor bracketing."},
    "interarrival": {"type": "array", "items": {"type": "number"}, "description": "Positive interarrival times for queue utilization floor."},
    "service": {"type": "array", "items": {"type": "number"}, "description": "Positive service times for queue utilization floor."},
    "C": {"type": "array", "items": {"type": "array", "items": {"type": "number"}}, "description": "m x n observation matrix for observability Gramian certification."},
    "candidates": {"type": "array", "items": {"type": "object"}, "description": "Candidate experiments with A, w, and cost for the MVI batch planner."},
    "receipt": {"type": "object", "description": "Receipt object to inspect structurally (receipt_inspect)."},
}
for _prop in COMMON_PARAM_PROPERTIES.values():
    _prop.setdefault("type", "object")

TOOLS: list[dict[str, Any]] = [
    {
        "name": "predict_mode_catalog",
        "description": (
            "List and filter the 52 Lean 4.36 formalized prediction and coupling capabilities (exactly 16 free offline modes "
            "and 36 paid kernel-certified modes). Filter by tier ('free', 'paid', 'all'), category, family, capability_id, "
            "mode_id, or free-text query. Returns public metadata, parameters, and Lean module references only; makes zero "
            "network calls and needs no API key."
        ),
        "annotations": {
            "title": "Predict Mode Catalog Lookup",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "tier": {"type": "string", "enum": ["free", "paid", "all"], "default": "all", "description": "Filter by freemium tier: 'free' (16 modes), 'paid' (36 modes), or 'all' (default 52)."},
                "category": {"type": "string", "description": "Optional category filter such as 'core-baseline', 'tail-risk', 'implied-volatility', 'conjugacy', 'multi-channel-coupling', or 'cross-family-e233'."},
                "family": {"type": "string", "description": "Optional family filter such as 'core', 'modes', 'grounded', 'materials', 'catalog-tool', or 'coupling'."},
                "capability_id": {"type": "string", "description": "Optional exact capability_id filter (e.g. 'certify_floor' or 'e233_boundary_transfer')."},
                "mode_id": {"type": "string", "description": "Optional source mode_id filter (e.g. 'certify_tail' or 'mvi')."},
                "query": {"type": "string", "description": "Optional case-insensitive keyword search across titles, descriptions, categories, and Lean module names."},
            },
            "required": [],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean", "description": "True when the catalog query executed successfully."},
                "status": {"type": "string", "description": "Status code ('OK' on success)."},
                "count": {"type": "integer", "description": "Number of capabilities returned after filtering."},
                "total": {"type": "integer", "description": "Total capabilities in the catalog (52)."},
                "total_capabilities": {"type": "integer", "description": "Total capabilities in the catalog (52)."},
                "free_count": {"type": "integer", "description": "Total number of free capabilities in the catalog (16)."},
                "paid_count": {"type": "integer", "description": "Total number of paid capabilities in the catalog (36)."},
                "n_free": {"type": "integer", "description": "Alias for free_count (16)."},
                "n_paid": {"type": "integer", "description": "Alias for paid_count (36)."},
                "capabilities": {"type": "array", "items": CAPABILITY_SUMMARY_SCHEMA, "description": "Matching public capability cards."},
                "modes": {"type": "array", "items": CAPABILITY_SUMMARY_SCHEMA, "description": "Alias of capabilities for clients expecting a 'modes' list."},
            },
            "required": ["ok", "status"],
            "additionalProperties": True,
        },
    },
    {
        "name": "predict_preflight_spend",
        "description": (
            "Run a zero-spend, zero-network preflight spend gate check for a specific capability or all 52 capabilities. "
            "Reports whether a capability runs free offline or is held at NO-RECEIPT because LEDGERWELL_API_KEY is unset "
            "or empty. Never exposes the API key value, never mints tokens, and never spends signature indices."
        ),
        "annotations": {
            "title": "Predict Preflight Spend Gate",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "capability_id": {"type": "string", "description": "Optional unique capability ID to preflight. Omit to preflight all 52 capabilities."},
                "mode_id": {"type": "string", "description": "Optional source mode_id to preflight when capability_id is not supplied."},
                "variant": {"type": "string", "description": "Optional variant disambiguator (e.g. 'floor' or 'discrimination' for 'certify')."},
                "max_index_spend": {"type": "number", "minimum": 0, "default": 5, "description": "Maximum allowed index spend budget for paid runs (default 5). Free runs always cost 0."},
                "seal_sha256": {"type": "string", "description": "Optional 64-character hex SHA-256 of a pre-run seal commitment to associate with this preflight."},
            },
            "required": [],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean", "description": "True when the preflight evaluation completed."},
                "status": {"type": "string", "description": "Preflight status such as OK, FREE-OFFLINE-OK, or NO-RECEIPT."},
                "decision": {"type": "string", "description": "Spend decision for a single target (ALLOW-FREE, NO-RECEIPT, or KEY-PRESENT-REMOTE-ONLY)."},
                "tier": {"type": "string", "description": "Tier of the target capability when a single target is checked."},
                "spend_allowed": {"type": "boolean", "description": "Whether spend is allowed locally (always false for local paid signing)."},
                "api_key_present": {"type": "boolean", "description": "Whether LEDGERWELL_API_KEY is set and non-empty in the environment (value is never returned)."},
                "fail_closed": {"type": "boolean", "description": "Whether the decision enforces fail-closed behavior."},
                "decisions": {"type": "array", "description": "Per-capability preflight decisions when checking all 52 capabilities."},
                "reason": {"type": "string", "description": "Human-readable explanation of the preflight decision."},
            },
            "required": ["ok", "status"],
            "additionalProperties": True,
        },
    },
    {
        "name": "predict_run_free",
        "description": (
            "Execute one of the 16 free prediction, boundary-floor, seal, preflight, lookup, batch MVI planner, or receipt "
            "inspection modes locally in memory. Requires zero API key, makes zero network calls, writes nothing to disk, "
            "and is deterministic for a given input. Omit 'inputs' to use bundled public baseline defaults. Returns an "
            "explicitly uncertified local evaluation (certified=false, receipt=null). Paid capability IDs are blocked by "
            "the fail-closed spend gate and return NO-RECEIPT without a key."
        ),
        "annotations": {
            "title": "Run Free Offline Prediction Mode",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "capability_id": {"type": "string", "description": "Unique capability_id of a free capability (e.g. 'certify_floor', 'floor_general', 'pre_run_seal'). Provide capability_id or mode_id."},
                "mode_id": {"type": "string", "description": "Alternative source mode_id of a free capability (e.g. 'certify_horizon'). Use 'variant' to disambiguate 'certify'."},
                "variant": {"type": "string", "description": "Optional variant when mode_id has multiple rows ('floor' or 'discrimination')."},
                "inputs": {"type": "object", "description": "Optional parameter overrides merged over the capability's bundled default_inputs (e.g. A, B, threshold, score, truth, candidates)."},
            },
            "required": [],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean", "description": "True when the free mode executed offline successfully (false for NO-RECEIPT or invalid input)."},
                "status": {"type": "string", "description": "Status string: OK, NO-RECEIPT, UNKNOWN-MODE, or BAD-INPUT."},
                "verdict": {"type": "string", "description": "Domain verdict of the evaluation (RESOLVED, GREEN-LIGHT, SEALED, or NO-RECEIPT for gated paid modes)."},
                "tier": {"type": "string", "enum": ["free", "paid"], "description": "Tier of the capability that was called."},
                "capability_id": {"type": "string", "description": "Resolved unique capability identifier."},
                "fail_closed": {"type": "boolean", "description": "True when a spend gate or input error blocked execution fail-closed."},
                "reason": {"type": "string", "description": "Fail-closed explanation when a paid mode is called without LEDGERWELL_API_KEY."},
                "certified": {"type": "boolean", "description": "Always false for free offline executions; local estimates are never kernel-signed receipts."},
                "receipt": {"type": ["object", "null"], "description": "Always null for free offline executions; receipts are never fabricated."},
                "evidence_tier": {"type": "string", "description": "Evidence classification (LOCAL-OFFLINE-ESTIMATE for free runs)."},
                "lean_version": {"type": "string", "description": "Lean version of the referenced formalization modules ('4.36')."},
                "lean_modules": {"type": "array", "items": {"type": "string", "description": "Lean module name."}, "description": "Lean 4.36 module references for the mode."},
                "result": {"type": "object", "description": "Deterministic computed metrics, verdict, floor values, and reasons for the free mode."},
            },
            "required": ["ok", "status"],
            "additionalProperties": True,
        },
    },
    {
        "name": "predict_request_certified",
        "description": (
            "Request live Lean 4.36 kernel-signed certification for one of the 36 paid modes. Enforces strict fail-closed "
            "spend gating: when LEDGERWELL_API_KEY is unset or empty, returns deterministic JSON with ok=false, "
            "status='NO-RECEIPT', verdict='NO-RECEIPT', tier='paid', fail_closed=true. Never fabricates a receipt or falls "
            "back to an unverified estimate even when a key is set (this local stdio server makes no remote calls; with a "
            "key it returns a content-addressed request_envelope for the official LedgerWell endpoint)."
        ),
        "annotations": {
            "title": "Request Kernel-Certified Prediction (Paid)",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "capability_id": {"type": "string", "description": "Unique capability_id of a paid mode from predict_mode_catalog (tier='paid'). Provide capability_id or mode_id."},
                "mode_id": {"type": "string", "description": "Alternative source mode_id of a paid mode (e.g. 'certify_tail', 'certify_impliedvol', 'certify_conjugacy')."},
                "variant": {"type": "string", "description": "Optional variant disambiguator when a mode_id has multiple variants."},
                "inputs": {"type": "object", "description": "Optional mode parameters to bind into the canonical certification request envelope."},
                "claim": {"type": "string", "description": "Optional human-readable claim statement bound into the certification request envelope."},
                "seal_sha256": {"type": "string", "description": "Optional 64-character hex SHA-256 of a pre-run commitment seal to bind to the request."},
                "seal": {"type": "object", "description": "Optional full pre-run seal object; its canonical body hash is bound to the request if consistent."},
            },
            "required": [],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean", "description": "False for NO-RECEIPT responses; never true without an independently verifiable receipt."},
                "status": {"type": "string", "description": "NO-RECEIPT for gated paid requests, or FREE-OFFLINE-NO-CERT-NEEDED for free capabilities."},
                "verdict": {"type": "string", "description": "NO-RECEIPT when certification cannot be issued locally."},
                "tier": {"type": "string", "enum": ["free", "paid"], "description": "Tier of the requested capability."},
                "fail_closed": {"type": "boolean", "description": "True on all fail-closed NO-RECEIPT responses."},
                "reason": {"type": "string", "description": "Deterministic reason why no certification receipt was issued."},
                "receipt": {"type": ["object", "null"], "description": "Always null from this local server; receipts are never fabricated."},
                "api_key_present": {"type": "boolean", "description": "Whether a non-empty LEDGERWELL_API_KEY was present (never returns the key)."},
                "request_envelope": {"type": "object", "description": "Canonical content-addressed request payload to submit to the official LedgerWell endpoint (only when key is set)."},
                "request_sha256": {"type": "string", "description": "SHA-256 hex digest of the canonical request_envelope."},
            },
            "required": ["ok", "status"],
            "additionalProperties": True,
        },
    },
    {
        "name": "predict_verify_receipt",
        "description": (
            "Verify a LedgerWell Ed25519 receipt offline using pure-stdlib Ed25519 signature verification over canonical "
            "JSON (sort_keys, compact separators) plus optional SHA-256 seal digest and receipt-to-seal binding checks. "
            "Accepts an in-memory envelope {'receipt': ..., 'signature': {'sig_hex': ...}} or inner receipt with 'signature'/'sig_hex', "
            "and a 32-byte public key (hex, base64, or PEM/SPKI). Fail-closed: returns ok=false unless the Ed25519 signature and "
            "all supplied seal checks pass; envelopes without an Ed25519 sig_hex (such as PQC rail-only envelopes) are never passed on structure alone."
        ),
        "annotations": {
            "title": "Verify Receipt Ed25519 Signature & Seal",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt": {"type": "object", "description": "Receipt envelope {'receipt': {...}, 'signature': {'sig_hex': '...'}} or inner receipt object. Recommended input."},
                "signature": {"type": ["object", "string"], "description": "Optional signature object {'sig_hex': '...'} or hex signature string when 'receipt' is passed as the inner receipt object."},
                "sig_hex": {"type": "string", "description": "Optional 128-character hex Ed25519 signature over canonical receipt JSON."},
                "receipt_json": {"type": "string", "description": "Raw JSON string of the receipt envelope as an alternative to 'receipt'."},
                "receipt_path": {"type": "string", "description": "Optional local file path to a .receipt.json file to read (read-only)."},
                "public_key": {"type": "string", "description": "Ed25519 public key as 64-char hex, base64 of 32-byte raw or SPKI DER key, or PEM text."},
                "public_key_hex": {"type": "string", "description": "Ed25519 public key as 64-character hexadecimal (alias for public_key)."},
                "public_key_path": {"type": "string", "description": "Optional local file path to a public key file (PEM, hex, or base64; read-only)."},
                "seal": {"type": "object", "description": "Optional pre-run seal object to check SHA-256 body integrity and bind against receipt.seal.sha256."},
                "seal_sha256": {"type": "string", "description": "Optional expected 64-character hex seal SHA-256 to cross-check against receipt.seal.sha256."},
            },
            "required": [],
            "additionalProperties": False,
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "ok": {"type": "boolean", "description": "True only when signature_valid is true and all supplied seal checks pass."},
                "status": {"type": "string", "description": "VERIFIED, INVALID, NO-RECEIPT, or BAD-JSON."},
                "signature_valid": {"type": "boolean", "description": "Whether the Ed25519 signature cryptographically verified over canonical receipt JSON."},
                "seal_valid": {"type": ["boolean", "null"], "description": "Seal body SHA-256 integrity result when a seal object is supplied, else null."},
                "seal_binding_valid": {"type": ["boolean", "null"], "description": "Receipt-to-seal hash binding result when checked, else null."},
                "evidence_tier": {"type": "string", "description": "Resulting evidence classification (KERNEL-SIGNED-VERIFIED, ED25519-VERIFIED, or UNVERIFIED)."},
                "receipt_name": {"type": ["string", "null"], "description": "Name field from the receipt if present."},
                "kind": {"type": ["string", "null"], "description": "Kind field from the receipt if present."},
                "reason": {"type": "string", "description": "Summary of the verification outcome."},
            },
            "required": ["ok", "status"],
            "additionalProperties": True,
        },
    },
]

for _tool in TOOLS:
    if _tool["name"] in ("predict_run_free", "predict_request_certified"):
        for _k, _v in COMMON_PARAM_PROPERTIES.items():
            _tool["inputSchema"]["properties"].setdefault(_k, _v)
    if _tool["name"] == "predict_preflight_spend":
        _tool["inputSchema"]["properties"].setdefault("threshold", COMMON_PARAM_PROPERTIES["threshold"])

TOOL_HANDLERS = {
    "predict_mode_catalog": tool_predict_mode_catalog,
    "predict_preflight_spend": tool_predict_preflight_spend,
    "predict_run_free": tool_predict_run_free,
    "predict_request_certified": tool_predict_request_certified,
    "predict_verify_receipt": tool_predict_verify_receipt,
}


# ---------------- JSON-RPC plumbing ----------------

def text_content(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "structuredContent": payload,
        "isError": not bool(payload.get("ok", False)) and payload.get("status") not in ("NO-RECEIPT",),
    }


def handle_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "initialize":
        client_proto = params.get("protocolVersion")
        proto = client_proto if isinstance(client_proto, str) and client_proto in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": (
                    "16 capabilities are free and run offline locally via predict_run_free. "
                    "36 paid capabilities require LEDGERWELL_API_KEY and fail closed with NO-RECEIPT via predict_request_certified. "
                    "Use predict_verify_receipt to verify Ed25519 receipts and seals offline."
                ),
            },
        }
    if method in ("notifications/initialized", "notifications/cancelled") or method is None or req_id is None and method.startswith("notifications/"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        handler = TOOL_HANDLERS.get(name) if isinstance(name, str) else None
        if handler is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {name}"},
            }
        try:
            payload = handler(arguments)
        except Exception as e:  # fail closed on unexpected handler failure; never crash the stdio loop
            payload = {"ok": False, "status": "TOOL-ERROR", "error": str(e), "fail_closed": True}
        return {"jsonrpc": "2.0", "id": req_id, "result": text_content(payload)}

    if req_id is None:
        return None
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def send(msg: dict[str, Any]) -> None:
    data = (json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8")
    if hasattr(sys.stdout, "buffer"):
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    else:
        sys.stdout.write(data.decode("utf-8"))
        sys.stdout.flush()


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as e:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {e.msg}"}})
            continue
        if isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, dict):
                    resp = handle_request(item)
                    if resp is not None:
                        send(resp)
            continue
        if not isinstance(parsed, dict):
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
            continue
        resp = handle_request(parsed)
        if resp is not None:
            send(resp)
    return 0


if __name__ == "__main__":
    sys.exit(main())
