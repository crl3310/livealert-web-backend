"""
LiveAlert — Report queue
========================
Hands every live report to a station admin, queues it when all admins are busy, and
flags it when its own station has no free units and no other station can take it.

Forwarding to another station is always done by an admin (the Forward button in report.py).
This module never moves a report between stations. For each live report that has a station
but no admin yet, a pass does this:

  1. ASSIGN    A free admin exists -> the report goes to the admin who has waited longest since
               their last report (round robin). Free = on duty with a live session (see
               accounts.is_admin_available) and not holding another open report.
  2. QUEUE     Every admin is busy -> the report waits (queueState = "queued"). Waiting reports
               are served highest threat level first, then oldest first.

Separately, the pass raises a CAPACITY ALERT: when a station is low on units (Forward would be
offered) but no other station can take the report either, the report gets
`capacityAlert = {at, reason}`. The alert is removed again as soon as forwarding is possible or
the report gets units / moves / ends.

An admin is busy from the moment a report is assigned until that report ends. When it ends,
the next queued report goes to the first admin who becomes free. If an admin logs out (or
their session goes stale) while holding a report, the report returns to the queue.

COST MODEL (important)
----------------------
This module does not poll Firestore. It keeps ActiveCalls and Responders in memory using
snapshot listeners: each collection is read ONCE at startup, afterwards only documents that
change are billed. A pass runs
  * shortly after any RELEVANT change to ActiveCalls / Responders (at most once per INTERVAL
    seconds; changes that only touch NOISE fields such as GPS pings do not wake it), and
  * every HEARTBEAT seconds regardless, to re-evaluate time-based rules (stale admin sessions).
NOTE: noise fields do not wake a pass, but the listener STILL BILLS one read per changed
document. Set DISPATCH_ADMIN_ROLES in production so GPS pings from field responders are never
delivered to this process at all.

Other reads: the "free units" scan (rate limited), the lease (1 read + 1 write per
LEASE_SECONDS/2, unless DISPATCH_QUEUE_USE_LEASE=0), forwarding checks for reports in a
low-capacity station, and one fresh read of an admin before a report is taken from them.

SAFETY RULES
------------
  * One failing report never stops the pass: every per-report step has its own try/except.
  * A report is only released from an admin after the admin's Responders document has been
    read fresh and confirmed unavailable, and the release itself is a transaction. If the
    cache and Firestore disagree, nothing is released and the listeners are restarted.
  * At most DISPATCH_QUEUE_MAX_RELEASES reports are released per pass (guards against a mass
    release if something upstream, such as a clock or a session writer, misbehaves).
  * A pass never runs on a half-loaded cache. Dead / failed listeners are detected and restarted.
  * An admin just handed a report stays busy even before the listener has delivered that change,
    so a lagging cache can never give one admin two reports.
  * health() reports whether passes are still succeeding; a watchdog (its own task) logs loudly
    when not. Repeated failures back off instead of hammering Firestore.

Fields kept on the ActiveCalls document:
  assignedStation.assignedAdminId / assignedAdminName / assignedAt   (inside assignedStation, so
      they are replaced together with the station when a report is forwarded)
  queueState ("assigned" | "queued"), queuedAt,
  capacityAlert {at, reason: "no_station_available" | "no_location"}
and on the admin's Responders document: lastReportAssignedAt.

Settings (environment):
  DISPATCH_QUEUE_ENABLED=0             turn the whole thing off
  DISPATCH_QUEUE_INTERVAL=3            minimum seconds between passes (change-triggered)
  DISPATCH_QUEUE_HEARTBEAT=30          max seconds between passes when nothing changes
  DISPATCH_QUEUE_USE_LEASE=1           MUST stay 1 if more than one server worker/instance runs.
                                       Set 0 only with exactly ONE worker.
  DISPATCH_QUEUE_LEASE_SECONDS=60      lease length (longer = fewer renewals, slower failover)
  DISPATCH_QUEUE_UNITS_MAX_AGE=120     rescan units at least this often (seconds)
  DISPATCH_QUEUE_STUCK_RECHECK=120     recheck an existing capacity alert this often (seconds)
  DISPATCH_QUEUE_ROUTE_RETRY=30        retry routing an unroutable report this often (seconds)
  DISPATCH_QUEUE_MAX_RELEASES=10       max reports taken back from admins in one pass
  DISPATCH_QUEUE_NOISE_FIELDS=...      comma list of fields whose changes do not wake a pass
  DISPATCH_ADMIN_ROLES=                comma list, e.g. "admin,Admin". If set, only Responders with
                                       a matching `role` are listened to (fewer billed reads).
                                       Leave empty only if admins are identified by `position`.
  DISPATCH_QUEUE_STATS_SECONDS=0       if > 0, print how many documents the listeners delivered
  DISPATCH_QUEUE_HEALTH_STALE=180      watchdog: log an error if no pass succeeded for this long
"""

import asyncio
import logging
import os
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from accounts import _is_admin_role, has_station, is_admin_available, route_unassigned
from firebase import get_db
from report import (
    assigned_admin_id, admin_clear_fields,
    _busy_unit_ids, _extract_unit_ids, _forward_options, _free_units_by_station, _has_ended,
    _is_archived, _report_station_id, _to_dt, firestore, queue_sort_key,
    FORWARD_WHEN_AT_MOST_UNITS, live_call_queries,
)

try:  # newer google-cloud-firestore; falls back to the positional form below
    from google.cloud.firestore_v1.base_query import FieldFilter
except Exception:  # pragma: no cover
    FieldFilter = None

log = logging.getLogger("dispatch_queue")

_TRUE = {"1", "true", "yes", "on"}


# ---------------------------------------------------------------------------
# Settings (a bad value never stops the server from booting: it logs and uses the default)
# ---------------------------------------------------------------------------
def _env_list(name: str, default: str = "") -> list[str]:
    return [p.strip() for p in os.getenv(name, default).split(",") if p.strip()]


def _env_float(name: str, default: float, minimum: float | None = None) -> float:
    raw = os.getenv(name)
    value = default
    if raw is not None and raw.strip():
        try:
            value = float(raw)
        except ValueError:
            log.warning("%s=%r is not a number; using %s", name, raw, default)
    if minimum is not None and value < minimum:
        log.warning("%s=%s is below the minimum %s; using %s", name, value, minimum, minimum)
        value = minimum
    return value


ENABLED = os.getenv("DISPATCH_QUEUE_ENABLED", "1").lower() in _TRUE
USE_LEASE = os.getenv("DISPATCH_QUEUE_USE_LEASE", "1").lower() in _TRUE
INTERVAL_SECONDS = _env_float("DISPATCH_QUEUE_INTERVAL", 3.0, 0.5)                 # min gap between passes
HEARTBEAT_SECONDS = max(INTERVAL_SECONDS, _env_float("DISPATCH_QUEUE_HEARTBEAT", 30.0, 1.0))

# How often the (expensive) "free units per station" scan and the per-report
# "can this report be forwarded anywhere?" check may run when something changed.
FORWARD_CHECK_SECONDS = 30
UNITS_MAX_AGE_SECONDS = _env_float("DISPATCH_QUEUE_UNITS_MAX_AGE", 120.0, 10.0)    # safety-net rescan
STUCK_RECHECK_SECONDS = _env_float("DISPATCH_QUEUE_STUCK_RECHECK", 120.0, 10.0)    # reports already alerted
ROUTE_RETRY_SECONDS = _env_float("DISPATCH_QUEUE_ROUTE_RETRY", 30.0, 5.0)          # unroutable reports
LEASE_SECONDS = max(60.0, _env_float("DISPATCH_QUEUE_LEASE_SECONDS", HEARTBEAT_SECONDS * 2))
STATS_SECONDS = _env_float("DISPATCH_QUEUE_STATS_SECONDS", 0.0, 0.0)
HEALTH_STALE_SECONDS = _env_float("DISPATCH_QUEUE_HEALTH_STALE", 180.0, 30.0)
MAX_RELEASES_PER_PASS = int(_env_float("DISPATCH_QUEUE_MAX_RELEASES", 10, 1))

CACHE_RESET_MIN_GAP = 300.0     # suspected-stale cache: never restart listeners more often than this
DEAD_LISTENER_RESET_GAP = 60.0  # a listener that has died: restart sooner (nothing works without it)
LISTENER_INACTIVE_GRACE = 90.0  # a listener may be briefly inactive while it reconnects
LISTENER_LOAD_TIMEOUT = 60.0    # how long start() waits for the first snapshot of each listener
UNITS_RETRY_SECONDS = 10.0      # after a failed units scan, wait this long before trying again
UNITS_MAX_STALE_SECONDS = 600.0 # never act on a units scan older than this
PENDING_CLAIM_TTL = 20.0        # how long a fresh assignment is trusted before the cache confirms it
MAX_BACKOFF_FACTOR = 20         # failed passes back off up to INTERVAL * this (and never above 60s)

# Fields that change constantly and do not affect queueing. A document whose only changes are in
# these fields is still stored in the cache, but does not wake a pass or invalidate the units scan.
# DO NOT add a field that accounts.is_admin_available() reads (session / last-seen / on-duty).
NOISE_FIELDS = set(_env_list(
    "DISPATCH_QUEUE_NOISE_FIELDS",
    "location,lat,lng,latitude,longitude,heading,speed,accuracy",
))

# Only listen to admins (Firestore "in" allows at most 30 values). Empty = whole collection.
ADMIN_ROLES = _env_list("DISPATCH_ADMIN_ROLES")[:30]

_EPOCH = datetime.min.replace(tzinfo=timezone.utc)
_STARTED_AT = time.monotonic()
_PASS_LOCK = threading.Lock()                 # one pass at a time inside this process
_OWNER = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"
_LOOP_RUNNING = False                         # True while dispatch_loop() is alive in this process
_last_forward_check: dict[str, float] = {}    # report id -> time.monotonic() of the last forward check
_route_tried: dict[str, float] = {}           # report id -> time.monotonic() of the last routing attempt
_pending_claims: dict[str, tuple[str, float]] = {}   # report id -> (admin id, when) not yet seen in the cache
_units_cache: dict[str, Any] = {"loaded": False, "at": -1e9, "tried": -1e9, "value": {}, "version": None}
_lease_local_until = 0.0                      # time.monotonic() until which we know we hold the lease
_last_pass = 0.0                              # time.monotonic() of the last pass that started
_last_ok: float | None = None                 # time.monotonic() of the last pass that completed (or was
                                              # correctly skipped because another worker holds the lease)
_fail_streak = 0                              # consecutive passes that raised
_last_warned: dict[str, float] = {}


def _warn_rate_limited(key: str, message: str, every: float = 60.0) -> None:
    now = time.monotonic()
    if now - _last_warned.get(key, -1e9) >= every:
        _last_warned[key] = now
        log.warning(message)


def _relevant(data: dict[str, Any] | None) -> dict[str, Any]:
    return {k: v for k, v in (data or {}).items() if k not in NOISE_FIELDS}


def _dt(value: Any) -> datetime | None:
    """_to_dt, but always timezone-aware, so comparisons can never raise on naive datetimes."""
    out = _to_dt(value)
    if isinstance(out, datetime) and out.tzinfo is None:
        out = out.replace(tzinfo=timezone.utc)
    return out


def _safe_unsubscribe(watch: Any) -> None:
    try:
        watch.unsubscribe()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Live in-memory copy of ActiveCalls + Responders (snapshot listeners)
# ---------------------------------------------------------------------------
class _LiveCache:
    """Reads each collection once, then receives only the documents that change."""

    COLLECTIONS = ("ActiveCalls", "Responders")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._start_lock = threading.Lock()
        self._docs: dict[str, dict[str, Any]] = {name: {} for name in self.COLLECTIONS}
        self._ready_events: list[threading.Event] = []
        self._watches: list[Any] = []
        self._started = False
        self._started_at = 0.0
        self._gen = 0                           # bumped by reset(); callbacks of old listeners are ignored
        self._last_reset = -1e9
        self._delivered = {name: 0 for name in self.COLLECTIONS}
        self._wake = 0                          # bumped on a relevant change or poke(): wakes the loop
        self._broken = False                    # a listener callback raised: the cache may be inconsistent
        self._inactive_since: float | None = None
        self.version = 0                        # bumped whenever a RELEVANT change arrives

    @staticmethod
    def _responders_query(db: Any) -> Any:
        col = db.collection("Responders")
        if not ADMIN_ROLES:
            return col
        if FieldFilter is not None:
            return col.where(filter=FieldFilter("role", "in", ADMIN_ROLES))
        return col.where("role", "in", ADMIN_ROLES)

    def start(self, db: Any) -> None:
        if self._started:
            return
        if not self._start_lock.acquire(blocking=False):
            return   # another thread is starting it; callers see ready() == False until it is done
        try:
            with self._lock:
                if self._started:
                    return
                self._started = True
                self._started_at = time.monotonic()
                self._broken = False
                self._inactive_since = None
                gen = self._gen

            # ActiveCalls: only LIVE reports (see report.live_call_queries), not the whole history.
            # Responders: the admins (or the whole collection when DISPATCH_ADMIN_ROLES is empty).
            watches: list[Any] = []
            try:
                sources = [("ActiveCalls", q) for q in live_call_queries(db)]
                sources.append(("Responders", self._responders_query(db)))
                events = [threading.Event() for _ in sources]
                with self._lock:
                    self._ready_events = events
                for (name, query), ready in zip(sources, events):
                    watches.append(query.on_snapshot(self._handler(name, ready, gen)))
            except Exception:
                for watch in watches:
                    _safe_unsubscribe(watch)
                with self._lock:
                    if gen == self._gen:
                        self._started = False
                        self._ready_events = []
                raise

            with self._lock:
                if gen != self._gen:   # reset()/stop() ran while we were registering
                    stale = True
                else:
                    stale = False
                    self._watches = watches
            if stale:
                for watch in watches:
                    _safe_unsubscribe(watch)
                return

            deadline = time.monotonic() + LISTENER_LOAD_TIMEOUT
            for event in events:
                event.wait(timeout=max(0.0, deadline - time.monotonic()))
        finally:
            self._start_lock.release()

    def _handler(self, name: str, ready: threading.Event, gen: int):
        def callback(col_snapshot, changes, read_time):   # runs on the Firestore watch thread
            try:
                with self._cond:
                    if gen != self._gen:
                        return   # a listener from before reset(): ignore
                    store = self._docs[name]
                    changed = False
                    for change in changes:
                        doc = change.document
                        if change.type.name == "REMOVED":
                            if store.pop(doc.id, None) is not None:
                                changed = True
                        else:
                            old = store.get(doc.id)
                            store[doc.id] = doc            # the cache always holds the newest copy
                            if old is None or _relevant(old.to_dict()) != _relevant(doc.to_dict()):
                                changed = True
                    self._delivered[name] += len(changes)
                    if changed:
                        self.version += 1
                        self._wake += 1
                        self._cond.notify_all()
            except Exception:
                # Never let an exception escape into the watch thread. The cache may now be
                # inconsistent, so flag it: the loop restarts the listeners.
                log.exception("listener callback for %s failed", name)
                with self._lock:
                    self._broken = True
            finally:
                ready.set()   # never leave start() waiting on a listener that did deliver
        return callback

    def ready(self) -> bool:
        with self._lock:
            events = list(self._ready_events)
        return bool(events) and all(event.is_set() for event in events)

    def snapshots(self, name: str) -> list[Any]:
        with self._lock:
            return list(self._docs[name].values())

    # -- waking the loop -----------------------------------------------------------------
    def poke(self) -> None:
        with self._cond:
            self._wake += 1
            self._cond.notify_all()

    def wait_for_wake(self, seen: int, timeout: float) -> int:
        """Blocks until something woke the loop since `seen`, or the timeout. Returns the current
        counter. Because the counter is compared (not a flag that is cleared), a change that
        arrives while a pass is running is never lost."""
        with self._cond:
            self._cond.wait_for(lambda: self._wake != seen, timeout=timeout)
            return self._wake

    def take_delivered(self) -> dict[str, int]:
        with self._lock:
            out = dict(self._delivered)
            for key in self._delivered:
                self._delivered[key] = 0
        return out

    # -- health ---------------------------------------------------------------------------
    def problem(self) -> str | None:
        """Why the listeners look unhealthy, or None. Detects callbacks that raised, listeners
        that never finished loading, and listeners that stopped (the Firestore client does not
        always reconnect after a permanent error, and then the cache silently goes stale)."""
        with self._lock:
            if not self._started:
                return None
            if self._broken:
                return "a listener callback failed"
            started_at = self._started_at
            watches = list(self._watches)
            events = list(self._ready_events)
        now = time.monotonic()
        if not (events and all(e.is_set() for e in events)) and now - started_at > 2 * LISTENER_LOAD_TIMEOUT:
            return "listeners did not finish loading"
        inactive = False
        for watch in watches:
            try:
                if getattr(watch, "is_active", True) is False:
                    inactive = True
            except Exception:
                pass
        if not inactive:
            self._inactive_since = None
            return None
        if self._inactive_since is None:
            self._inactive_since = now
        if now - self._inactive_since > LISTENER_INACTIVE_GRACE:
            return "a listener stopped"
        return None

    def _teardown(self) -> None:
        with self._cond:
            self._gen += 1
            watches, self._watches = self._watches, []
            self._started = False
            self._ready_events = []
            self._docs = {name: {} for name in self.COLLECTIONS}
            self._broken = False
            self._inactive_since = None
            self._wake += 1
            self._cond.notify_all()
        for watch in watches:
            _safe_unsubscribe(watch)

    def reset(self, min_gap: float = CACHE_RESET_MIN_GAP) -> bool:
        """Drop the listeners and the cached copy; the next pass re-reads everything.
        Rate limited, because a restart re-reads (and bills) every document."""
        now = time.monotonic()
        if now - self._last_reset < min_gap:
            return False
        self._last_reset = now
        self._teardown()
        return True

    def stop(self) -> None:
        self._teardown()


_CACHE = _LiveCache()


# ---------------------------------------------------------------------------
# Pure helpers (no database access)
# ---------------------------------------------------------------------------
def _station_key(station_id: Any) -> str:
    return str(station_id or "").strip().upper()


def _admin_name(data: dict[str, Any]) -> str:
    name = f"{data.get('firstName', '')} {data.get('lastName', '')}".strip()
    return name or str(data.get("email") or "").strip() or "Admin"


def order_free_admins(admins: list[dict[str, Any]], busy_ids: set[str]) -> list[dict[str, Any]]:
    """Free admins, the one who has waited longest since their last report first."""
    free = [a for a in admins if a["available"] and a["id"] not in busy_ids]
    return sorted(free, key=lambda a: (a["lastAssigned"] or _EPOCH, a["id"]))


def _mark_local_assigned(data: dict[str, Any], admin: dict[str, Any]) -> None:
    """Mirror a successful claim into this pass's copy. Tolerates a missing / non-dict
    assignedStation so a bookkeeping problem can never look like a failed assignment."""
    assigned = data.get("assignedStation")
    if not isinstance(assigned, dict):
        assigned = {}
        data["assignedStation"] = assigned
    assigned["assignedAdminId"] = admin["id"]
    assigned["assignedAdminName"] = admin["name"]
    data["queueState"] = "assigned"


# ---------------------------------------------------------------------------
# Loading (from the in-memory cache: no Firestore reads, except routing)
# ---------------------------------------------------------------------------
def _load_admins(db: Any) -> dict[str, dict[str, Any]]:
    admins: dict[str, dict[str, Any]] = {}
    for doc in _CACHE.snapshots("Responders"):
        data = doc.to_dict() or {}
        if not _is_admin_role(data.get("role") or data.get("position")):
            continue
        admins[doc.id] = {
            "id": doc.id,
            "name": _admin_name(data),
            "station": _station_key(data.get("stationId")),
            "available": is_admin_available(data),   # time-based, evaluated on cached data
            "lastAssigned": _dt(data.get("lastReportAssignedAt")),
        }
    return admins


def _load_reports(db: Any) -> dict[str, dict[str, Any]]:
    """Live reports that have a station (routing the station-less ones first, with a retry delay)."""
    live = []
    for doc in _CACHE.snapshots("ActiveCalls"):
        data = doc.to_dict() or {}
        # An ended report no longer keeps its admin busy and is never assigned.
        if not _is_archived(data) and not _has_ended(data):
            live.append((doc, data))

    now_m = time.monotonic()
    live_ids = {doc.id for doc, _ in live}
    for report_id in list(_route_tried):             # forget reports that are gone
        if report_id not in live_ids:
            _route_tried.pop(report_id, None)

    # Only try to route a report again after ROUTE_RETRY_SECONDS, so a report without a usable
    # location does not cost reads on every pass.
    unrouted = [doc for doc, data in live
                if not has_station(data) and now_m - _route_tried.get(doc.id, -1e9) >= ROUTE_RETRY_SECONDS]
    for doc in unrouted:
        _route_tried[doc.id] = now_m

    routed: dict[str, Any] = {}
    if unrouted:
        try:
            routed = {d.id: d for d in route_unassigned(db, unrouted)}
        except Exception as exc:
            log.warning("routing failed, will retry: %r", exc)

    reports: dict[str, dict[str, Any]] = {}
    for doc, data in live:
        data = (routed.get(doc.id) or doc).to_dict() or data
        station = _report_station_id(data)
        if station:
            reports[doc.id] = {
                "id": doc.id,
                "ref": db.collection("ActiveCalls").document(doc.id),
                "data": data,
                "station": station,
            }
    return reports


def _free_units(db: Any) -> dict[str, list]:
    """Free units per station, shared by all reports.

    Rescanned only when the cache changed since the last scan (and the last scan is at least
    FORWARD_CHECK_SECONDS old), or as a safety net every UNITS_MAX_AGE_SECONDS. A failed scan is
    not retried for UNITS_RETRY_SECONDS. This RAISES (instead of returning an empty or very old
    answer) when there is no trustworthy scan, because "no units anywhere" would wrongly trigger
    capacity alerts for every report.
    """
    now = time.monotonic()
    age = now - _units_cache["at"]
    changed = _units_cache["version"] != _CACHE.version
    due = (changed and age >= FORWARD_CHECK_SECONDS) or age >= UNITS_MAX_AGE_SECONDS
    if due and now - _units_cache["tried"] >= UNITS_RETRY_SECONDS:
        _units_cache["tried"] = now
        value = _free_units_by_station(db, _busy_unit_ids(db, ""))
        _units_cache.update(value=value, at=time.monotonic(), version=_CACHE.version, loaded=True)
    if not _units_cache["loaded"]:
        raise RuntimeError("free-unit scan has not succeeded yet")
    if time.monotonic() - _units_cache["at"] > UNITS_MAX_STALE_SECONDS:
        raise RuntimeError("free-unit scan is too old to trust")
    return _units_cache["value"]


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------
def _claim(db: Any, ref: Any, station_key: str, admin: dict[str, Any], now: datetime) -> bool:
    """Gives the report to the admin, unless somebody else got there first (or it ended / moved)."""

    @firestore.transactional
    def txn(tx):
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return False
        current = snap.to_dict() or {}
        if assigned_admin_id(current) or _has_ended(current):
            return False
        if _extract_unit_ids(current):   # units were assigned meanwhile: already being dispatched
            return False
        if _station_key(_report_station_id(current)) != station_key:
            return False
        tx.update(ref, {
            "assignedStation.assignedAdminId": admin["id"],
            "assignedStation.assignedAdminName": admin["name"],
            "assignedStation.assignedAt": now,
            "queueState": "assigned",
            "queuedAt": current.get("queuedAt") or now,
        })
        return True

    return txn(db.transaction())


def _release(db: Any, ref: Any, admin_id: str, now: datetime) -> bool:
    """Takes the report back from the admin, but only if the live document still says that admin
    holds it (it may have been forwarded, reassigned or ended since the cache last saw it)."""

    @firestore.transactional
    def txn(tx):
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return False
        current = snap.to_dict() or {}
        if _has_ended(current) or assigned_admin_id(current) != admin_id:
            return False
        tx.update(ref, {
            **admin_clear_fields(),
            "queueState": "queued",
            "queuedAt": current.get("queuedAt") or now,
        })
        return True

    return txn(db.transaction())


def _admin_really_gone(db: Any, admin_id: str, station_key: str) -> bool:
    """Reads the admin's document fresh (1 read) before a report is taken from them.
    Any error propagates, which means the report simply stays assigned."""
    snap = db.collection("Responders").document(admin_id).get()
    if not snap.exists:
        return True
    data = snap.to_dict() or {}
    if not _is_admin_role(data.get("role") or data.get("position")):
        return True
    if _station_key(data.get("stationId")) != station_key:
        return True
    return not is_admin_available(data)


def _set_alert(r: dict[str, Any], alert: dict[str, Any] | None, stats: dict[str, int]) -> None:
    if alert is None:
        r["ref"].update({"capacityAlert": firestore.DELETE_FIELD})
        r["data"].pop("capacityAlert", None)
        stats["alerts_cleared"] += 1
    else:
        r["ref"].update({"capacityAlert": alert})
        r["data"]["capacityAlert"] = alert
        stats["alerts"] += 1


def _acquire_lease(db: Any) -> bool:
    """So that several server workers do not run a pass at the same moment.

    The lease is only renewed in Firestore when less than half of it is left, so this costs
    ~1 read + 1 write per LEASE_SECONDS/2 instead of per pass. With USE_LEASE off it costs nothing.
    (Assignments are also protected by transactions, so a lease overlap cannot double-assign a
    REPORT; the lease is what keeps two workers from handing one ADMIN two reports.)
    """
    global _lease_local_until
    if not USE_LEASE:
        return True
    if time.monotonic() < _lease_local_until - LEASE_SECONDS / 2:
        return True

    ref = db.collection("DispatchLocks").document("queue")
    now = datetime.now(timezone.utc)

    @firestore.transactional
    def txn(tx):
        held = ref.get(transaction=tx).to_dict() or {}
        until = _dt(held.get("until"))
        if until and until > now and held.get("owner") != _OWNER:
            return False
        tx.set(ref, {"owner": _OWNER, "until": now + timedelta(seconds=LEASE_SECONDS)})
        return True

    got = txn(db.transaction())
    if got:
        _lease_local_until = time.monotonic() + LEASE_SECONDS
    else:
        _lease_local_until = 0.0
    return got


def _release_lease(db: Any) -> None:
    """On shutdown: let another worker take over immediately instead of after the lease expires."""
    global _lease_local_until
    if not USE_LEASE or _lease_local_until <= time.monotonic():
        return
    _lease_local_until = 0.0
    ref = db.collection("DispatchLocks").document("queue")
    now = datetime.now(timezone.utc)

    @firestore.transactional
    def txn(tx):
        held = ref.get(transaction=tx).to_dict() or {}
        if held.get("owner") == _OWNER:
            tx.set(ref, {"owner": _OWNER, "until": now})

    txn(db.transaction())


# ---------------------------------------------------------------------------
# The pass
# ---------------------------------------------------------------------------
def _run(db: Any) -> dict[str, int]:
    now = datetime.now(timezone.utc)
    stats = {"released": 0, "assigned": 0, "queued": 0, "alerts": 0, "alerts_cleared": 0,
             "errors": 0, "cache_suspect": 0}

    def failed(step: str, report_id: str, exc: Exception) -> None:
        stats["errors"] += 1
        log.error("report %s skipped in %s: %s: %s", report_id, step, exc.__class__.__name__, exc)

    reports = _load_reports(db)
    admins = _load_admins(db)

    # 0. An admin who is no longer available (logged out, session lost, moved station) gives
    #    their report back to the queue. The cache only NOMINATES them: the admin's document is
    #    read fresh first, and the release is a transaction on the live report.
    nominated = []
    for r in reports.values():
        admin_id = assigned_admin_id(r["data"])
        if not admin_id:
            continue
        admin = admins.get(admin_id)
        if admin is not None and admin["available"] and admin["station"] == _station_key(r["station"]):
            continue
        nominated.append((r, admin_id))

    gone_cache: dict[tuple[str, str], bool] = {}   # one fresh read per admin per pass
    for r, admin_id in nominated:
        if stats["released"] >= MAX_RELEASES_PER_PASS:
            _warn_rate_limited("release_cap",
                               f"release cap ({MAX_RELEASES_PER_PASS}) reached in one pass; the rest "
                               "wait for the next pass. If this repeats, check admin sessions.")
            break
        try:
            key = (admin_id, _station_key(r["station"]))
            if key not in gone_cache:
                gone_cache[key] = _admin_really_gone(db, admin_id, key[1])
            if not gone_cache[key]:
                # The cache says unavailable, Firestore says available: the cache is stale (or
                # DISPATCH_ADMIN_ROLES does not match this admin's role). Keep the assignment.
                stats["cache_suspect"] = 1
                _warn_rate_limited(
                    f"suspect:{admin_id}",
                    f"cache disagrees with Firestore about admin {admin_id}; keeping report {r['id']} "
                    "assigned (check DISPATCH_ADMIN_ROLES if this repeats)",
                )
                continue
            if not _release(db, r["ref"], admin_id, now):
                continue   # it changed since the cache saw it; the next pass sees the new state
            assigned = r["data"].get("assignedStation")
            if isinstance(assigned, dict):
                for name in ("assignedAdminId", "assignedAdminName", "assignedAt"):
                    assigned.pop(name, None)
            r["data"]["queueState"] = "queued"
            stats["released"] += 1
        except Exception as exc:
            failed("release", r["id"], exc)

    # Assignments made a moment ago that the listener may not have delivered yet. Until the cache
    # shows them, that admin stays busy and that report is not handed out again.
    now_m = time.monotonic()
    pending_admins: set[str] = set()
    pending_reports: set[str] = set()
    for report_id, (admin_id, since) in list(_pending_claims.items()):
        r = reports.get(report_id)
        if r is None or now_m - since >= PENDING_CLAIM_TTL or assigned_admin_id(r["data"]):
            _pending_claims.pop(report_id, None)   # confirmed by the cache, gone, or too old to trust
            continue
        pending_admins.add(admin_id)
        pending_reports.add(report_id)

    # Reports that still need an admin. One that already has units is being dispatched
    # (or predates this feature), so it is left alone.
    waiting = [r for r in reports.values()
               if not assigned_admin_id(r["data"]) and not _extract_unit_ids(r["data"])
               and r["id"] not in pending_reports]
    busy_admins = {assigned_admin_id(r["data"]) for r in reports.values() if assigned_admin_id(r["data"])}
    busy_admins |= pending_admins

    # 1. Capacity alert. Only reports an admin could still forward are looked at: no units assigned,
    #    and the station is low enough on free units that the Forward button would be offered.
    #    If even then no other station can take the report, flag it; otherwise make sure no flag stays.
    units_state: dict[str, Any] = {"tried": False, "value": None}

    def free_units_or_none() -> dict[str, list] | None:
        if not units_state["tried"]:      # one attempt per pass, shared by every report
            units_state["tried"] = True
            try:
                units_state["value"] = _free_units(db)
            except Exception as exc:
                stats["errors"] += 1
                log.error("free-unit scan unavailable, capacity step skipped this pass: %s: %s",
                          exc.__class__.__name__, exc)
        return units_state["value"]

    for r in reports.values():
        try:
            has_alert = bool(r["data"].get("capacityAlert"))
            if _extract_unit_ids(r["data"]):
                if has_alert:
                    _set_alert(r, None, stats)
                continue
            free_units = free_units_or_none()
            if free_units is None:
                break                                 # no trustworthy unit data: change nothing
            if len(free_units.get(r["station"], [])) > FORWARD_WHEN_AT_MOST_UNITS:
                if has_alert:
                    _set_alert(r, None, stats)       # the station has units again
                continue
            # Low on units: the (expensive) forwarding check, less often for already-alerted reports.
            interval = STUCK_RECHECK_SECONDS if has_alert else FORWARD_CHECK_SECONDS
            if time.monotonic() - _last_forward_check.get(r["id"], -1e9) < interval:
                continue
            _last_forward_check[r["id"]] = time.monotonic()

            options = _forward_options(db, r["id"], r["data"])
            stuck = not options["canForward"] and options["reason"] in ("no_station_available", "no_location")
            if stuck and not has_alert:
                _set_alert(r, {"at": now, "reason": options["reason"]}, stats)
            elif not stuck and has_alert:
                _set_alert(r, None, stats)
        except Exception as exc:
            failed("capacity", r["id"], exc)

    for report_id in list(_last_forward_check):   # forget reports that no longer exist
        if report_id not in reports:
            _last_forward_check.pop(report_id, None)

    # 2 + 3. Per station: hand reports to free admins, queue the rest.
    by_station: dict[str, list[dict[str, Any]]] = {}
    for r in waiting:
        by_station.setdefault(_station_key(r["station"]), []).append(r)

    for station_key, station_reports in by_station.items():
        station_admins = [a for a in admins.values() if a["station"] == station_key]
        if not any(a["available"] for a in station_admins):
            _warn_rate_limited(
                f"no_admin:{station_key}",
                f"{len(station_reports)} report(s) waiting at station {station_key} and no admin is "
                "on duty there (reports stay queued until one logs in)",
                every=300.0,
            )
        free = order_free_admins(station_admins, busy_admins)
        for r in sorted(station_reports, key=lambda r: queue_sort_key(r["id"], r["data"])):
            try:
                if not free:   # every admin is busy: the report waits its turn
                    if r["data"].get("queueState") != "queued":
                        r["ref"].update({"queueState": "queued", "queuedAt": r["data"].get("queuedAt") or now})
                        r["data"]["queueState"] = "queued"
                        stats["queued"] += 1
                    continue
                admin = free[0]
                # False = somebody else got there first (another worker, or the report ended / moved);
                # the admin stays free for the next report.
                if not _claim(db, r["ref"], station_key, admin, now):
                    continue
                free.pop(0)
                busy_admins.add(admin["id"])
                _pending_claims[r["id"]] = (admin["id"], time.monotonic())
                stats["assigned"] += 1
                _mark_local_assigned(r["data"], admin)
                try:
                    db.collection("Responders").document(admin["id"]).update({"lastReportAssignedAt": now})
                except Exception as exc:   # the report IS assigned; only the round-robin stamp is missing
                    log.warning("could not stamp lastReportAssignedAt for %s: %r", admin["id"], exc)
            except Exception as exc:
                failed("assign", r["id"], exc)

    return stats


def _start_cache() -> None:
    """Starts the listeners (serialised with passes, so a pass never sees a half-started cache)."""
    with _PASS_LOCK:
        _CACHE.start(get_db())


def run_dispatch_pass(force: bool = False) -> dict[str, int] | None:
    """One pass over every live report. Returns what it did, or None if it did not run
    (switched off, throttled, cache not loaded yet, another pass is already running, or another
    worker holds the lease).

    Called from report.update_report without force: while the loop is running this only wakes the
    loop and returns immediately, so an API request never waits for (or pays for) a pass. If the
    loop is not running, calls closer than INTERVAL_SECONDS to the previous pass are skipped and
    anything else runs inline, as before. The loop itself passes force=True."""
    global _last_pass, _last_ok, _fail_streak
    if not ENABLED:
        return None
    if not force and _LOOP_RUNNING:
        _CACHE.poke()
        return None
    if not _PASS_LOCK.acquire(blocking=False):
        return None
    try:
        if not force and time.monotonic() - _last_pass < INTERVAL_SECONDS:
            _CACHE.poke()   # make sure the loop runs soon instead
            return None
        _last_pass = time.monotonic()

        db = get_db()
        _CACHE.start(db)
        if not _CACHE.ready():
            _warn_rate_limited("not_ready", "pass skipped: listeners have not finished loading")
            return None   # never run on a half-loaded cache: it would look like every admin left
        if not _acquire_lease(db):
            _last_ok = time.monotonic()   # healthy: another worker is doing the work
            _fail_streak = 0
            return None

        stats = _run(db)
        _last_ok = time.monotonic()
        _fail_streak = 0
        if stats["assigned"] or stats["released"] or stats["queued"] or stats["alerts"] or stats["alerts_cleared"]:
            log.info("pass: %s", stats)
        if stats.get("cache_suspect") and _CACHE.reset():
            log.warning("cache disagreed with Firestore: listeners restarted, re-reading on the next pass")
        return stats
    except Exception:  # a failed pass must never take the server down; the next one retries
        _fail_streak += 1
        log.exception("pass failed (%d in a row)", _fail_streak)
        return None
    finally:
        _PASS_LOCK.release()


def health() -> dict[str, Any]:
    """For a /health endpoint or a monitor. healthy=False means no pass has completed recently."""
    reference = _last_ok if _last_ok is not None else _STARTED_AT
    age = time.monotonic() - reference
    return {
        "enabled": ENABLED,
        "loop_running": _LOOP_RUNNING,
        "cache_ready": _CACHE.ready(),
        "listener_problem": _CACHE.problem(),
        "failed_passes_in_a_row": _fail_streak,
        "seconds_since_last_ok_pass": None if _last_ok is None else round(age, 1),
        "healthy": (not ENABLED) or age < HEALTH_STALE_SECONDS,
    }


def _check_cache_health() -> None:
    problem = _CACHE.problem()
    if not problem:
        return
    with _PASS_LOCK:   # never restart the listeners in the middle of a pass
        if _CACHE.reset(min_gap=DEAD_LISTENER_RESET_GAP):
            log.error("listener problem (%s): listeners restarted, cache will be re-read", problem)
        else:
            _warn_rate_limited("listener_problem", f"listener problem ({problem}); restart is rate limited")


def _watchdog() -> None:
    state = health()
    if state["enabled"] and not state["healthy"]:
        _warn_rate_limited(
            "watchdog",
            f"NO SUCCESSFUL PASS FOR {HEALTH_STALE_SECONDS:g}s+ (cache_ready={state['cache_ready']}, "
            f"listener_problem={state['listener_problem']}). New reports may not be assigned to admins.",
            every=60.0,
        )


async def _watchdog_loop() -> None:
    """Its own task, so it still reports when the main loop is stuck inside a hung pass."""
    while True:
        await asyncio.sleep(30)
        try:
            _watchdog()
        except Exception:
            log.exception("watchdog failed")


def _backoff_seconds() -> float:
    if _fail_streak <= 0:
        return INTERVAL_SECONDS
    return min(60.0, INTERVAL_SECONDS * min(2 ** _fail_streak, MAX_BACKOFF_FACTOR))


async def dispatch_loop() -> None:
    """Started by server.py when the app starts."""
    global _LOOP_RUNNING
    if not ENABLED:
        print("[dispatch_queue] switched off (DISPATCH_QUEUE_ENABLED=0)")
        return
    print(f"[dispatch_queue] event-driven (min gap {INTERVAL_SECONDS:g}s, heartbeat {HEARTBEAT_SECONDS:g}s, "
          f"lease {'on' if USE_LEASE else 'off'}, admin-only listener {'on' if ADMIN_ROLES else 'off'})")
    if not ADMIN_ROLES:
        log.warning("DISPATCH_ADMIN_ROLES is empty: listening to the WHOLE Responders collection, so every "
                    "responder GPS update is a billed read. Set it in production.")
    if not USE_LEASE:
        log.warning("DISPATCH_QUEUE_USE_LEASE=0: only safe with exactly one server worker/instance.")

    _LOOP_RUNNING = True
    watchdog_task = asyncio.create_task(_watchdog_loop())
    try:
        try:
            await asyncio.to_thread(_start_cache)
        except Exception:
            log.exception("initial listener start failed; passes will retry")

        seen = -1                      # -1 so the first pass runs immediately
        last_stats = time.monotonic()
        while True:
            try:
                # Sleeps until a relevant change in ActiveCalls/Responders, or until the heartbeat.
                seen = await asyncio.to_thread(_CACHE.wait_for_wake, seen, HEARTBEAT_SECONDS)
                await asyncio.to_thread(_check_cache_health)
                await asyncio.to_thread(run_dispatch_pass, True)
                if STATS_SECONDS > 0 and time.monotonic() - last_stats >= STATS_SECONDS:
                    print(f"[dispatch_queue] documents delivered by listeners in the last "
                          f"{time.monotonic() - last_stats:.0f}s: {_CACHE.take_delivered()}")
                    last_stats = time.monotonic()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("dispatch loop iteration failed")
            await asyncio.sleep(_backoff_seconds())   # coalesces bursts; backs off while passes fail
    finally:
        _LOOP_RUNNING = False
        watchdog_task.cancel()


def shutdown() -> None:
    """Optional: call from the app's shutdown hook. Stops the listeners and hands the lease over
    immediately so another worker takes over without waiting for the lease to expire."""
    _CACHE.stop()
    try:
        _release_lease(get_db())
    except Exception:
        log.warning("could not release the lease on shutdown", exc_info=True)