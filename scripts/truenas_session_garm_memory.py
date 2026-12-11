"""Target-specific projection of already acquired reporting events.

Source: exact TrueNAS 25.04.2.6 reporting/events.py, realtime_reporting/memory.py
and truenas_meminfo.chart.py. The chart units are bytes. Netdata missing values
default to zero; source age is not conveyed by the event. Never authorize a
launch or equate transport delivery time to metric age.
"""
from truenas_session_garm_census import SYSTEM_VERSION, require, validate_binding
from truenas_session_hot_resources import project_guest_memory
from truenas_session_manifest import SessionError

COLLECTION = 'reporting.realtime:{"interval":2}'
MAX_DELIVERY_NS = 30 * 10**9


def project(binding, identity_before, identity_after, envelope, *, acknowledged_ns,
            delivered_ns, finished_ns, max_delivery_ns):
    """No connection, subscription, credential, privilege or dispatch capability.

    Identity and delivery timestamps must come from the already owned observation
    transport. Positive projections remain insufficient for resource admission.
    """
    binding_sha = validate_binding(binding)
    for n in (acknowledged_ns, delivered_ns, finished_ns, max_delivery_ns):
        require(type(n) is int and n >= 0, "TIMING_UNVERIFIED")
    require(0 < max_delivery_ns <= MAX_DELIVERY_NS
            and acknowledged_ns < delivered_ns <= finished_ns
            and finished_ns - acknowledged_ns <= max_delivery_ns, "TIMING_UNVERIFIED")
    expected = {"version": SYSTEM_VERSION,
                "guest_identity_sha256": binding["guest_identity_sha256"],
                "boot_identity_sha256": binding["boot_identity_sha256"]}
    for ident in (identity_before, identity_after):
        require(type(ident) is dict and all(ident.get(k) == v for k,v in expected.items()),
                "METRIC_IDENTITY_UNVERIFIED")
    installed = identity_before.get("guest_installed_memory_bytes")
    require(type(installed) is int and installed > 0
            and type(identity_after.get("guest_installed_memory_bytes")) is int
            and identity_after["guest_installed_memory_bytes"] == installed, "METRIC_IDENTITY_UNVERIFIED")
    require(type(envelope) is dict and envelope.get("collection") == COLLECTION
            and envelope.get("msg") == "added", "EVENT_UNVERIFIED")
    fields = envelope.get("fields")
    require(type(fields) is dict and fields.get("failed_to_connect") is False,
            "METRIC_SOURCE_UNVERIFIED")
    # Reuse the existing units/type/range projection, but the older exact target
    # substitutes zero for an absent Netdata dimension. Zero is not affirmative
    # memory evidence even when installed memory matches.
    try:
        witness = project_guest_memory(fields, installed)
    except SessionError:
        raise SessionError("METRIC_VALUE_UNVERIFIED") from None
    require(witness["guest_available_memory_bytes"] > 0, "METRIC_ZERO_OR_MISSING")
    return {
        "schema": "truenas-garm-memory-projection/v1",
        "classification": "METRIC_PROJECTED_NOT_ADMITTED",
        "binding_sha256": binding_sha, **expected,
        "guest_installed_memory_bytes": installed,
        "guest_available_memory_bytes": witness["guest_available_memory_bytes"],
        "acknowledged_monotonic_ns": acknowledged_ns,
        "delivered_monotonic_ns": delivered_ns,
        "finished_monotonic_ns": finished_ns,
        "delivery_delay_ns": delivered_ns - acknowledged_ns,
        "source_sample_age_proven": False,
        "continuous_peak_observed": False,
        "source_custody_attested": False,
        "resource_admission_inferred": False,
        "native_launch_authorized": False,
    }
