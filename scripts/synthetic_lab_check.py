"""Run isolated predicate-derived SPL checks in the synthetic lab index.

Run with the Hecate Runner virtual environment from the workspace root.
Fixtures are generated from rules and do not demonstrate attack fidelity.
"""

import json
import os
import time
from pathlib import Path
from uuid import uuid4

from dotenv import dotenv_values
from hecate_agent.core.splunk_client import SplunkClient
from hecate_agent.core.splunk_credentials import splunk_token
from hecate_runner.bas.forwarder import forward_events_to_splunk, resolve_splunk_verify_ssl
from hecate_runner.bas.siem_verifier import SiemAlertVerifier
from hecate_runner.bas.synthesizer import synthesize_events_from_rule

workspace = Path.cwd()
env = {**dotenv_values(workspace / '.env', interpolate=False), **os.environ}
run_id = uuid4().hex
events = []
cases = []
expected_counts = {'H-0030': 4, 'H-0033': 2, 'H-0038': 6, 'H-0041': 3, 'H-0042': 2}

for hunt_id, expected in expected_counts.items():
    rules = sorted((workspace / 'queries' / hunt_id).glob('*.yml'))
    if len(rules) != expected:
        raise SystemExit(f'{hunt_id}: expected {expected} rules, found {len(rules)}')
    for rule in rules:
        positive, benign = synthesize_events_from_rule(rule.read_text(), hunt_id=hunt_id)
        if not positive or len(benign) < 2:
            raise SystemExit(f'{rule}: missing generated controls')
        if rule.stem == 'network_connection__pan_os_globalprotect_gateway_process_outbound_https_connecti':
            benign.append({**positive, 'DestinationIp': '10.1.2.3'})
        if rule.stem == 'process_creation__macos_clickfix_curl_quarantine_bypass_and_hidden_exec':
            benign.append({**positive, 'CommandLine': '/bin/sh -c whoami'})
        case_id = uuid4().hex
        for label, event in [('positive', positive), *[('benign', b) for b in benign]]:
            event.update({'review_run': run_id, 'review_case': case_id, 'review_label': label})
            events.append(event)
        cases.append((hunt_id, rule, case_id, len(benign)))

print(f'Ingesting {len(events)} events for {len(cases)} rules', flush=True)
accepted = forward_events_to_splunk(
    events, index='hecate_synthetic', sourcetype='hecate:telemetry', workspace=workspace
)
if accepted != len(events):
    raise SystemExit(f'Ingested {accepted} of {len(events)} events; results are incomplete')

host = env.get('SPLUNK_HOST') or env.get('SPLUNK_URL')
if not host:
    raise SystemExit('SPLUNK_HOST or SPLUNK_URL is required')
client = SplunkClient(
    host=host,
    token=splunk_token('read', env),
    username=env.get('SPLUNK_USERNAME') or env.get('SPLUNK_AUTH_USER'),
    password=env.get('SPLUNK_PASSWORD') if env.get('HECATE_STRICT_CREDENTIAL_ROLES', '').lower() not in {'1', 'true', 'yes'} else None,
    verify_ssl=resolve_splunk_verify_ssl(env, host_url=host),
)
verifier = SiemAlertVerifier(workspace)
base = f'index=hecate_synthetic | spath | search review_run="{run_id}"'
base += ' | eval review_case=mvindex(review_case,0), review_label=mvindex(review_label,0)'
expected_total = len(events)
for attempt in range(10):
    rows = client.search(base + ' | stats count by review_case review_label', earliest_time='-15m', max_count=len(events))
    available = {(row['review_case'], row['review_label']): int(row['count']) for row in rows}
    if all(available.get((case, 'positive')) == 1 and available.get((case, 'benign')) == n for _, _, case, n in cases):
        break
    time.sleep(2)
else:
    raise SystemExit(f'Not all {expected_total} positive and benign events became searchable')

results = []
for hunt_id, rule, case_id, _ in cases:
    try:
        spl = rule.with_suffix('.spl').read_text().strip()
        query = verifier._force_lab_index(spl, 'hecate_synthetic')
        query += f' | search review_run="{run_id}" review_case="{case_id}"'
        query += ' | eval review_label=mvindex(review_label,0) | stats count by review_label'
        rows = client.search(query, earliest_time='-15m', max_count=10)
        counts = {row['review_label']: int(row['count']) for row in rows}
        result = {'hunt': hunt_id, 'rule': rule.name, 'positive': counts.get('positive', 0), 'benign': counts.get('benign', 0)}
    except Exception as exc:
        result = {'hunt': hunt_id, 'rule': rule.name, 'error': str(exc)}
    results.append(result)
    print(json.dumps(result), flush=True)

if any(result.get('positive') != 1 or result.get('benign') != 0 for result in results):
    raise SystemExit(1)
print('All generated positive cases matched and benign controls did not match.')
