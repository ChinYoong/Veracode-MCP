from veracode_client import VeracodeClient
import os, xml.etree.ElementTree as ET
from dotenv import load_dotenv
load_dotenv()

c = VeracodeClient(os.environ['VERACODE_API_ID'], os.environ['VERACODE_API_KEY'])
raw = c._get_xml('detailedreport.do', params={'build_id': '64267151'})
ns = {'v': 'https://www.veracode.com/schema/reports/export/1.0'}

print("=== MODULES SCANNED ===")
for mod in raw.findall('.//v:module', ns):
    print("  %s | LOC: %s" % (mod.get('name'), mod.get('loc')))

all_flaws = raw.findall('.//v:flaw', ns)
cwe78 = [f for f in all_flaws if f.get('cweid', '') == '78']

print("\nTotal flaws: %d" % len(all_flaws))
print("CWE-78 findings: %d" % len(cwe78))

for flaw in cwe78:
    print()
    print("Issue %s | Sev %s | Status: %s" % (
        flaw.get('issueid'), flaw.get('severity'), flaw.get('remediation_status')))
    print("  File:   %s:%s" % (flaw.get('sourcefile'), flaw.get('line')))
    print("  Module: %s" % flaw.get('module'))
    print("  Func:   %s" % flaw.get('functionprototype'))
    print("  Scope:  %s" % flaw.get('scope'))
    print("  Sink:   %s" % flaw.get('type'))
    # Show a snippet of description to see the taint source
    desc = flaw.get('description', '')
    # Find "tainted data originated from" in description
    idx = desc.find('tainted data originated')
    if idx >= 0:
        print("  Taint:  ...%s..." % desc[idx:idx+200])
