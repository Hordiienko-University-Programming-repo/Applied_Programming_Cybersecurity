import xml.etree.ElementTree as ET


def load_alerts(path, target):
    root = ET.parse(path).getroot()
    alerts = {}

    for site in root.findall('site'):
        if site.get('name') != target:
            continue

        for a in site.findall('./alerts/alertitem'):
            alert_id = a.findtext('alertRef') or a.findtext('pluginid')

            alerts[alert_id] = {
                'name': a.findtext('alert'),
                'risk': a.findtext('riskdesc'),
                'count': a.findtext('count')
            }

    return alerts


before = load_alerts(
    'artifacts/zap-full-local.xml',
    'http://juiceshop:3000'
)

after = load_alerts(
    'artifacts/zap-hardened.xml',
    'http://nginx'
)

if not before or not after:
    raise SystemExit('Check report files and target names')

print('NOT DETECTED AFTER HARDENING:')

for alert_id in before.keys() - after.keys():
    print(before[alert_id]['risk'], '|', before[alert_id]['name'])

print('\nREMAINING:')

for alert_id in before.keys() & after.keys():
    print(after[alert_id]['risk'], '|', after[alert_id]['name'])

print('\nNEW ALERTS:')

for alert_id in after.keys() - before.keys():
    print(after[alert_id]['risk'], '|', after[alert_id]['name'])

print('\nBefore:', len(before))
print('After:', len(after))

reduction = (len(before) - len(after)) / len(before) * 100
print(f'Reduction: {reduction:.1f}%')
