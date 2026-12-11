import sys
sys.stdout.reconfigure(encoding='utf-8')

path = 'backend/tests/test_rca_agent.py'
with open(path, 'r', encoding='utf-8') as f:
    content = f.read()

NEW_TESTS = '''

# ===========================================================================
# CPU RCA mathematical correctness tests (regression for cpu_percent bug)
# ===========================================================================

def _make_cpu_incident(
    db,
    cpu_percent: float,
    cpu_overload: bool,
    threshold: float = 90.0,
    status: str = 'CLASSIFIED',
):
    '''
    '''Create a CLASSIFIED PERFORMANCE_DEGRADATION incident with realistic
    CPU metrics evidence, matching what probes.py + event_detector.py produce.
    '''
    '''
    import json
    from agents.detected_event import utcnow
    from models import Incident

    evidence = {
        'ok': True,
        'error': None,
        'cpu_percent': cpu_percent,
        'memory_percent': 12.0,
        'disk_percent': 30.0,
        'cpu_overload': cpu_overload,
        'high_cpu': cpu_percent >= threshold or cpu_overload,
        'high_memory': False,
        'high_disk': False,
        'url': 'http://target-app:8080/metrics',
    }
    description = (
        f'CPU utilization ({cpu_percent:.1f}%) exceeded the configured '
        f'threshold ({threshold:.0f}%). '
        f'cpu_overload_flag={cpu_overload}. '
        'Sustained high CPU may degrade application responsiveness.'
    )
    inc = Incident(
        incident_type='PERFORMANCE_DEGRADATION',
        severity='HIGH',
        title='Target application high CPU usage detected',
        description=description,
        source='probe:target-app:/metrics',
        service_name='target-app',
        status=status,
        fingerprint='probe:target-app:high_cpu',
        correlation_id='performance:target-app:cpu',
        detected_at=utcnow(),
        last_seen_at=utcnow(),
        occurrence_count=1,
        evidence=json.dumps(evidence),
        root_cause=None,
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return inc


def test_cpu_rca_above_threshold_correct_message(db_session):
    '''R-CPU-1: When measured cpu_percent >= threshold, RCA correctly claims exceeded.'''
    from agents import rca_agent as rca_mod
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence

    inc = _make_cpu_incident(db_session, cpu_percent=95.0, cpu_overload=True)

    with patch.object(rca_mod, 'RCA_ENABLED', True), \\
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0):

        pack = collect_evidence(inc, db_session)
        result = deterministic_decision_hierarchy(inc, pack)

    assert result is not None, 'TIER 3 must fire for high_cpu fingerprint'
    # CORRECT: root_cause must contain the actual comparison
    assert '>=' in result.root_cause, (
        f'Root cause must contain >= when cpu actually exceeds threshold, got: {result.root_cause!r}'
    )
    assert '95.0' in result.root_cause, (
        f'Root cause must show actual cpu_percent=95.0, got: {result.root_cause!r}'
    )
    assert '90' in result.root_cause, 'Root cause must show threshold'
    # NEVER say "8.x% >= 90%" or similar false comparisons
    assert result.confidence >= 0.86, f'High confidence expected when above threshold, got {result.confidence}'


def test_cpu_rca_below_threshold_no_false_claim(db_session):
    '''R-CPU-2: When measured cpu_percent < threshold, RCA must NOT claim threshold exceeded.'''
    from agents import rca_agent as rca_mod
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence

    # Simulate the bug scenario: cpu_percent=8.8, but cpu_overload=True (app flag set)
    inc = _make_cpu_incident(db_session, cpu_percent=8.8, cpu_overload=True)

    with patch.object(rca_mod, 'RCA_ENABLED', True), \\
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0):

        pack = collect_evidence(inc, db_session)
        result = deterministic_decision_hierarchy(inc, pack)

    assert result is not None, 'TIER 3 must still fire (fingerprint=probe:target-app:high_cpu)'

    # CRITICAL: must NOT claim 8.8 >= 90
    rc = result.root_cause
    reason = result.reason

    # The false claim pattern: "8.8% >= 90%" must be absent
    import re
    false_claim = re.search(r'8[\.\d]*%?\s*>=\s*90', rc + reason)
    assert false_claim is None, (
        f'RCA must never claim cpu_percent ({8.8}%) >= threshold (90%) when it is not. '
        f'root_cause={rc!r}, reason={reason!r}'
    )

    # Must not say "exceeded the configured threshold" with >= in root_cause for 8.8%
    if '>=' in rc:
        # If >= appears, the numbers must be correct (i.e. actual >= threshold)
        assert False, (
            f'root_cause contains >= but measured CPU (8.8%) did not exceed threshold (90%): {rc!r}'
        )

    # Must acknowledge that measured value is below threshold or reflect uncertainty
    combined = rc.lower() + reason.lower()
    assert any(keyword in combined for keyword in [
        'below', 'elevated', 'flag', 'spike', 'mismatch', 'inconclusive', 'transient'
    ]), (
        f'When cpu_percent < threshold, RCA must acknowledge the discrepancy. '
        f'root_cause={rc!r}, reason={reason!r}'
    )

    # Must show the actual cpu value (8.8)
    assert '8.8' in rc or '8.8' in reason, (
        f'Actual cpu_percent 8.8 must appear in root_cause or reason. '
        f'root_cause={rc!r}, reason={reason!r}'
    )

    # Confidence must be lower than when actually above threshold
    assert result.confidence < 0.86, (
        f'Confidence must be reduced when measured value is below threshold. '
        f'Got {result.confidence}'
    )


def test_cpu_rca_exactly_at_threshold(db_session):
    '''R-CPU-3: When cpu_percent == threshold exactly, >= claim is correct.'''
    from agents import rca_agent as rca_mod
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence

    inc = _make_cpu_incident(db_session, cpu_percent=90.0, cpu_overload=True)

    with patch.object(rca_mod, 'RCA_ENABLED', True), \\
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0):

        pack = collect_evidence(inc, db_session)
        result = deterministic_decision_hierarchy(inc, pack)

    assert result is not None
    # 90.0 >= 90.0 is true -- so >= claim is valid
    assert '>=' in result.root_cause, (
        f'At exactly the threshold, >= claim is correct. Got: {result.root_cause!r}'
    )
    assert result.confidence >= 0.86


def test_cpu_rca_below_threshold_no_overload_flag(db_session):
    '''R-CPU-4: cpu_percent < threshold AND cpu_overload=False -- no false claim.'''
    from agents import rca_agent as rca_mod
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence

    inc = _make_cpu_incident(db_session, cpu_percent=8.8, cpu_overload=False)

    with patch.object(rca_mod, 'RCA_ENABLED', True), \\
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0):

        pack = collect_evidence(inc, db_session)
        result = deterministic_decision_hierarchy(inc, pack)

    assert result is not None, 'TIER 3 fires via fingerprint probe:target-app:high_cpu'
    # Must NOT claim the threshold was exceeded
    assert '>=' not in result.root_cause, (
        f'8.8% < 90% -- root_cause must not contain >=: {result.root_cause!r}'
    )
    assert result.confidence < 0.86


def test_cpu_rca_full_analyze_below_threshold(db_session):
    '''R-CPU-5: Full analyze_incident with cpu_percent < threshold -- status becomes RCA_COMPLETE, no false claim.'''
    from agents import rca_agent as rca_mod

    inc = _make_cpu_incident(db_session, cpu_percent=8.8, cpu_overload=True)

    with patch.object(rca_mod, 'RCA_ENABLED', True), \\
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0), \\
         patch.object(rca_mod, 'GEMINI_API_KEY', ''):

        result = _run(rca_mod.analyze_incident(inc.id, db=db_session))

    assert not result.skipped, f'Expected non-skipped RCA, got skip_reason={result.skip_reason!r}'
    assert result.root_cause, 'root_cause must be populated'
    # Must not contain false >= claim
    assert '>=' not in result.root_cause, (
        f'Full RCA with cpu 8.8% must not claim >= threshold: {result.root_cause!r}'
    )
    # Incident must have transitioned to RCA_COMPLETE
    db_session.expire_all()
    from models import Incident
    updated = db_session.query(Incident).filter(Incident.id == inc.id).first()
    assert updated.status == 'RCA_COMPLETE', f'Expected RCA_COMPLETE, got {updated.status!r}'
    assert updated.root_cause == result.root_cause


def test_cpu_rca_full_analyze_above_threshold(db_session):
    '''R-CPU-6: Full analyze_incident with cpu_percent >= threshold -- correct >= claim.'''
    from agents import rca_agent as rca_mod

    inc = _make_cpu_incident(db_session, cpu_percent=94.5, cpu_overload=True)

    with patch.object(rca_mod, 'RCA_ENABLED', True), \\
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0), \\
         patch.object(rca_mod, 'GEMINI_API_KEY', ''):

        result = _run(rca_mod.analyze_incident(inc.id, db=db_session))

    assert not result.skipped
    assert '>=' in result.root_cause, (
        f'94.5% >= 90% is true -- root_cause must reflect this: {result.root_cause!r}'
    )
    assert '94.5' in result.root_cause or '94.5' in result.reason

    db_session.expire_all()
    from models import Incident
    updated = db_session.query(Incident).filter(Incident.id == inc.id).first()
    assert updated.status == 'RCA_COMPLETE'
    assert '>=' in updated.root_cause
'''

content += NEW_TESTS

with open(path, 'w', encoding='utf-8') as f:
    f.write(content)

import re
tests = re.findall(r'^def (test_\w+)', content, re.MULTILINE)
print(f'Total tests after addition: {len(tests)}')
print('New CPU tests:')
for t in tests:
    if 'cpu' in t.lower():
        print(' ', t)
