"""Run isolated predicate-derived SPL checks in the synthetic lab index.

Run with the Hecate Runner virtual environment from the workspace root.
Fixtures are generated from rules and do not demonstrate attack fidelity.
"""
from pathlib import Path
from uuid import uuid4
import json, time, urllib3
from dotenv import dotenv_values
from hecate_runner.bas.synthesizer import synthesize_events_from_rule
from hecate_runner.bas.forwarder import forward_events_to_splunk
from hecate_runner.bas.siem_verifier import SiemAlertVerifier
from hecate_agent.core.splunk_client import SplunkClient
urllib3.disable_warnings()
w=Path.cwd(); env=dotenv_values(w/'.env');run=uuid4().hex; events=[]; cases=[]
for hid in ['H-0030','H-0033','H-0038','H-0041','H-0042']:
 for p in sorted((w/'queries'/hid).glob('*.yml')):
  tp,bs=synthesize_events_from_rule(p.read_text(),hunt_id=hid); case=uuid4().hex
  if p.stem == 'network_connection__pan_os_globalprotect_gateway_process_outbound_https_connecti':
   bs.append({**tp, 'DestinationIp': '10.1.2.3'})
  if p.stem == 'process_creation__macos_clickfix_curl_quarantine_bypass_and_hidden_exec':
   bs.append({**tp, 'CommandLine': '/bin/sh -c whoami'})
  for label,event in [('positive',tp),*[('benign',b) for b in bs]]:
   event.update({'review_run':run,'review_case':case,'review_label':label});events.append(event)
  cases.append((hid,p,case))
print('ingesting',len(events),'events for',len(cases),'rules',flush=True)
accepted=forward_events_to_splunk(events,index='hecate_synthetic',sourcetype='hecate:telemetry',workspace=w)
print('accepted',accepted,flush=True)
if accepted != len(events):
 raise SystemExit('Not all synthetic events were ingested; results are incomplete.')
time.sleep(4)
c=SplunkClient(host=env['SPLUNK_HOST'],username=env.get('SPLUNK_USERNAME'),password=env.get('SPLUNK_PASSWORD'),verify_ssl=False); verifier=SiemAlertVerifier(w); results=[]
for hid,p,case in cases:
 try:
  spl=p.with_suffix('.spl').read_text().strip(); query=verifier._force_lab_index(spl,'hecate_synthetic')+f' | search review_run="{run}" review_case="{case}" | eval review_label=mvindex(review_label,0) | stats count by review_label'
  rows=c.search(query,earliest_time='-15m',max_count=10); counts={r['review_label']:int(r['count']) for r in rows}; result={'hunt':hid,'rule':p.name,'positive':counts.get('positive',0),'benign':counts.get('benign',0)}
 except Exception as exc:result={'hunt':hid,'rule':p.name,'error':str(exc)}
 results.append(result);print(json.dumps(result),flush=True)

if any(r.get('positive', 0) != 1 or r.get('benign', 0) != 0 for r in results):
 raise SystemExit(1)
print('All generated positive cases matched and benign controls did not match.')
