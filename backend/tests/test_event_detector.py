from agents.event_detector import event_from_log_line, events_from_probes


def test_postgres_down_creates_critical_outage():
    events = events_from_probes(
        {
            "postgres_target": {"ok": False, "error": "OperationalError: connection refused"},
            "target_health": {"ok": True, "status_code": 200},
            "target_ready": {"ok": False, "status_code": 503, "error": "Database unavailable"},
            "target_tickets": {"ok": False, "status_code": 503, "error": "Database unavailable"},
            "target_metrics": {"ok": False, "error": "connection refused"},
        }
    )
    fingerprints = {event.fingerprint for event in events}
    assert "probe:postgres-target:database_unavailable" in fingerprints
    assert "probe:target-app:ready_failed" in fingerprints
    db_event = next(e for e in events if e.service_name == "postgres-target")
    assert db_event.severity == "CRITICAL"
    assert db_event.incident_type == "SERVICE_OUTAGE"


def test_healthy_snapshot_creates_no_events():
    events = events_from_probes(
        {
            "postgres_target": {"ok": True, "error": None},
            "target_health": {"ok": True, "status_code": 200},
            "target_ready": {"ok": True, "status_code": 200},
            "target_tickets": {"ok": True, "status_code": 200},
            "target_metrics": {
                "ok": True,
                "cpu_percent": 10,
                "memory_percent": 20,
                "disk_percent": 30,
                "high_cpu": False,
                "high_memory": False,
                "high_disk": False,
            },
        }
    )
    assert events == []



def test_high_cpu_creates_performance_incident():
    events = events_from_probes(
        {
            "postgres_target": {"ok": True},
            "target_health": {"ok": True},
            "target_ready": {"ok": True},
            "target_tickets": {"ok": True},
            "target_metrics": {
                "ok": True,
                "cpu_percent": 95,
                "memory_percent": 20,
                "high_cpu": True,
                "high_memory": False,
            },
        }
    )
    assert any(e.fingerprint == "probe:target-app:high_cpu" for e in events)


def test_cpu_overload_flag_does_not_claim_numeric_threshold_was_exceeded():
    events = events_from_probes(
        {
            "postgres_target": {"ok": True},
            "target_health": {"ok": True},
            "target_ready": {"ok": True},
            "target_tickets": {"ok": True},
            "target_metrics": {
                "ok": True,
                "cpu_percent": 7.4,
                "cpu_overload": True,
                "high_cpu": True,
                "memory_percent": 20,
                "disk_percent": 30,
                "high_memory": False,
                "high_disk": False,
            },
        }
    )
    event = next(e for e in events if e.fingerprint == "probe:target-app:high_cpu")
    assert "below the configured threshold (90%)" in event.description
    assert "7.4%) exceeded" not in event.description


def test_real_log_line_still_classifies():
    event = event_from_log_line(
        "2026-09-01 14:00:00 ERROR target-app: CONNECTION_REFUSED connecting to postgres",
        "application.log",
    )
    assert event is not None
    assert event.incident_type == "CONNECTIVITY_ISSUE"
    assert event.fingerprint == "log:target-app:CONNECTIVITY_ISSUE"


def test_high_disk_creates_disk_full_incident():
    """Disk usage above threshold must emit a distinct DISK_FULL event."""
    events = events_from_probes(
        {
            "postgres_target": {"ok": True},
            "target_health": {"ok": True},
            "target_ready": {"ok": True},
            "target_tickets": {"ok": True},
            "target_metrics": {
                "ok": True,
                "cpu_percent": 10,
                "memory_percent": 20,
                "disk_percent": 92,
                "high_cpu": False,
                "high_memory": False,
                "high_disk": True,
            },
        }
    )
    disk_events = [e for e in events if e.fingerprint == "probe:target-app:high_disk"]
    assert len(disk_events) == 1
    assert disk_events[0].incident_type == "DISK_FULL"
    assert disk_events[0].severity == "HIGH"
    assert "disk" in disk_events[0].title.lower()


def test_normal_disk_creates_no_disk_event():
    """Disk usage below threshold must NOT emit any disk event."""
    events = events_from_probes(
        {
            "postgres_target": {"ok": True},
            "target_health": {"ok": True},
            "target_ready": {"ok": True},
            "target_tickets": {"ok": True},
            "target_metrics": {
                "ok": True,
                "cpu_percent": 10,
                "memory_percent": 20,
                "disk_percent": 30,
                "high_cpu": False,
                "high_memory": False,
                "high_disk": False,
            },
        }
    )
    assert not any(e.fingerprint == "probe:target-app:high_disk" for e in events)
