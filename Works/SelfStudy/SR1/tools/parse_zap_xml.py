import sys
import csv
import xml.etree.ElementTree as ET
from pathlib import Path

path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('artifacts/zap-baseline.xml')

root = ET.parse(path).getroot()
alerts = root.findall('.//alertitem')

rows = []

for a in alerts:
    risk = a.findtext('riskdesc', '')
    name = a.findtext('alert', '')

    for i in a.findall('./instances/instance'):
        rows.append([
            risk,
            name,
            i.findtext('uri', ''),
            i.findtext('param', ''),
            i.findtext('attack', ''),
            i.findtext('evidence', '')
        ])

csv_path = path.with_name(path.stem + '-findings.csv')
md_path = path.with_name(path.stem + '-findings.md')

with open(csv_path, 'w', newline='', encoding='utf-8') as f:
    w = csv.writer(f)
    w.writerow(['risk', 'name', 'url', 'param', 'attack', 'evidence'])
    w.writerows(rows)


def clean(value):
    return ' '.join(value.split()).replace('|', '\\|').replace('<', '&lt;').replace('>', '&gt;')


with open(md_path, 'w', encoding='utf-8') as f:
    f.write('| Risk | Name | URL | Param | Evidence |\n')
    f.write('|---|---|---|---|---|\n')

    for risk, name, url, param, attack, evidence in rows:
        cells = [risk, name, url, param, evidence]
        f.write('| ' + ' | '.join(clean(x) for x in cells) + ' |\n')

print('Alerts:', len(alerts))
print('Instances:', len(rows))
print('Wrote', csv_path)
print('Wrote', md_path)
