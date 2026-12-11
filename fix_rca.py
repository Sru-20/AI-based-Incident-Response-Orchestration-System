import sys

path = 'backend/agents/rca_agent.py'
with open(path, 'r', encoding='utf-8') as f:
    src = f.read()

# Find and replace the block by line-based approach
lines = src.splitlines(keepends=True)
result = []
i = 0
while i < len(lines):
    # Detect the start of the block to replace
    if '# Build a root_cause that includes measured values when available' in lines[i]:
        # Skip until we reach the end of the old block (the else: for confidence)
        # Collect all lines until we see the closing of the else block
        block_start = i
        # Find the line with the last line of the old block
        # The block ends after the 'evidence JSON.' line
        j = i
        while j < len(lines) and 'evidence JSON.' not in lines[j]:
            j += 1
        # j is now the line with 'evidence JSON.'  -- skip j+1 more (closing paren + blank)
        j += 1  # include 'evidence JSON.'
        while j < len(lines) and lines[j].strip() in (')', ''):
            if lines[j].strip() == ')':
                j += 1
                break
            j += 1

        # Insert the new block
        new_block = '''        # Build a root_cause that is always mathematically accurate.
        # Only claim "exceeded threshold" when the measured value actually does so.
        measured_above_threshold = (
            cpu_percent is not None and cpu_percent >= threshold
        )

        if measured_above_threshold:
            root_cause = (
                f"CPU utilization exceeded the configured threshold "
                f"({cpu_percent:.1f}% >= {threshold:.0f}%)."
            )
        elif cpu_percent is not None and cpu_overload:
            # Application signalled cpu_overload=True but measured value is below
            # the control-plane threshold.  Report accurately - do not fabricate
            # a false numeric comparison.
            root_cause = (
                f"CPU utilization is elevated ({cpu_percent:.1f}%); the target-app "
                f"cpu_overload flag was set even though the measured value is below "
                f"the configured threshold ({threshold:.0f}%). This may indicate a "
                f"short spike captured by the application before the control-plane "
                f"polled, or a threshold mismatch between the two systems."
            )
        elif cpu_percent is not None:
            root_cause = (
                f"CPU utilization ({cpu_percent:.1f}%) did not exceed the configured "
                f"threshold ({threshold:.0f}%) at measurement time, but a high-CPU "
                f"signal was detected via fingerprint or correlation_id."
            )
        else:
            root_cause = (
                "CPU utilization exceeded the configured threshold on the target application host."
            )

        # Confidence reflects evidence quality and whether values are consistent
        if measured_above_threshold and cpu_overload:
            confidence = 0.90
            reason = (
                f"Metrics probe reported cpu_percent={cpu_percent:.1f}% which is at or "
                f"above the configured CPU_PERCENT_THRESHOLD={threshold:.0f}%, and "
                f"cpu_overload=True was set. This is direct measured evidence of "
                f"sustained CPU saturation."
            )
        elif measured_above_threshold:
            confidence = 0.86
            reason = (
                f"Metrics probe reported cpu_percent={cpu_percent:.1f}% at or above "
                f"the configured threshold of {threshold:.0f}%."
            )
        elif cpu_percent is not None and cpu_overload:
            # Measured value below threshold but flag set -- medium confidence;
            # the overload signal is real but numeric check does not confirm.
            confidence = 0.65
            reason = (
                f"Metrics probe reported cpu_percent={cpu_percent:.1f}%, which is "
                f"below the configured CPU_PERCENT_THRESHOLD={threshold:.0f}%. "
                f"However, cpu_overload=True was set by the target-app. This "
                f"suggests a transient spike or an internal application-side "
                f"threshold that differs from the control-plane configuration."
            )
        elif cpu_percent is not None:
            confidence = 0.60
            reason = (
                f"Metrics probe reported cpu_percent={cpu_percent:.1f}%. "
                f"The measured value is below threshold ({threshold:.0f}%) but a "
                f"high-CPU fingerprint was detected. Evidence is inconclusive."
            )
        else:
            # Fingerprint-only or description-based -- still strong but no raw number
            confidence = 0.82
            reason = (
                "High CPU fingerprint or correlation_id indicates CPU threshold was "
                "exceeded. Actual cpu_percent value was not available in the stored "
                "evidence JSON."
            )
'''
        result.append(new_block)
        i = j
    else:
        result.append(lines[i])
        i += 1

new_src = ''.join(result)
if new_src == src:
    print('ERROR: No replacement was made')
    sys.exit(1)

with open(path, 'w', encoding='utf-8') as f:
    f.write(new_src)

line_count = len(new_src.splitlines())
print(f'OK: file updated, {line_count} lines')
