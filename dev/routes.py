"""Writes one real page per category and tool (dist-static/<route>/index.html) and a full sitemap.
Run after: node dev/build-static.mjs https://kalimech.com"""
import re, html, os, json, datetime
BASE = 'https://kalimech.com'
D = os.path.join(os.path.dirname(__file__), '..', 'dist-static')
src = open(os.path.join(D, 'index.html'), encoding='utf8').read()
def part(k):
    m = re.search(r"\n" + k + r":\{n:'([^']+)',short:'[^']*',group:'[^']*',s:'((?:[^'\\]|\\.)+)'", src)
    return m.group(1), m.group(2).replace("\\'", "'")
R = {}
CAT = {'fasteners': ('Fasteners: screws, nuts, washers, spacers and T-nuts', 'Free generators for metric screws, nuts, washers, spacers and T-nuts, with drawings, 3D preview and STEP, STL, DXF and PDF downloads.'),
       'motion': ('Motion parts: gears, pulleys, shafts, couplers and bearings', 'Free generators for gears, GT2, GT3 and HTD pulleys, shafts, couplers and bearing seats, plus a belt length calculator. STEP, STL, DXF and PDF downloads.'),
       'mounting': ('Mounting: brackets and NEMA motor mounts', 'Free generators for brackets and NEMA 14, 17 and 23 motor mounts, with drawings, 3D preview and STEP, STL, DXF and PDF downloads.'),
       'gearboxes': ('Gearboxes: planetary, cycloidal and harmonic drives', 'Free generators for planetary gearboxes, cycloidal drives and harmonic drives, with assembly guides, a torque calculator and STEP, STL, DXF and PDF downloads.'),
       'geartypes': ('Gears: spur, helical, herringbone and bevel', 'Pick a gear type: spur, helical, herringbone or bevel. Involute teeth, hubs, keyways and set screws, with STEP, STL, DXF and PDF downloads.')}
for k, (t, d) in CAT.items(): R[k] = (t + ' | KaliMech', d)
for k in ['screws', 'nuts', 'washers', 'spacers', 'tnuts', 'pulleys', 'gears', 'cycloidal', 'planetary', 'harmonic', 'shafts', 'couplers', 'bearings', 'brackets', 'motors']:
    n, s = part(k); R[k] = (n + ': free STL, STEP and DXF | KaliMech', s + ' Free, no sign-up.')
R['belts'] = ('Belt length calculator for GT2, GT3 and HTD belts | KaliMech', 'Find the belt length and the nearest stock closed belt for two timing pulleys and a centre distance. GT2, GT3, HTD 3M and HTD 5M. Free, no sign-up.')
R['torque'] = ('Torque calculator for gearboxes and belt drives | KaliMech', 'Output torque, speed, efficiency and losses through belts, gears and gearboxes, with material recommendations. Free, no sign-up.')

def esc(x): return html.escape(x, quote=True)
for k, (title, desc) in R.items():
    h = src.replace('<html lang="en"', f'<html lang="en" data-route="{k}"', 1)
    assert 'data-route' in h, 'html tag not found'
    h = re.sub(r'<title>[^<]*</title>', f'<title>{esc(title)}</title>', h, count=1)
    h = re.sub(r'(<meta name="description" content=")[^"]*', lambda m: m.group(1) + esc(desc), h, count=1)
    h = h.replace(f'<link rel="canonical" href="{BASE}/">', f'<link rel="canonical" href="{BASE}/{k}">', 1)
    h = h.replace(f'<meta property="og:url" content="{BASE}/">', f'<meta property="og:url" content="{BASE}/{k}">', 1)
    for p in ('og:title', 'og:description'):
        h = re.sub(r'(<meta property="' + p + '" content=")[^"]*', lambda m: m.group(1) + esc(title.replace(' | KaliMech', '') if 'title' in p else desc), h, count=1)
    for p in ('twitter:title', 'twitter:description'):
        h = re.sub(r'(<meta name="' + p + '" content=")[^"]*', lambda m: m.group(1) + esc(title.replace(' | KaliMech', '') if 'title' in p else desc), h, count=1)
    os.makedirs(os.path.join(D, k), exist_ok=True)
    open(os.path.join(D, k, 'index.html'), 'w', encoding='utf8').write(h)
today = datetime.date.today().isoformat()
urls = [(f'{BASE}/', '1.0')] + [(f'{BASE}/{k}', '0.8' if k in CAT else '0.7') for k in R]
open(os.path.join(D, 'sitemap.xml'), 'w').write('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    ''.join(f'  <url><loc>{u}</loc><lastmod>{today}</lastmod><priority>{p}</priority></url>\n' for u, p in urls) + '</urlset>\n')
print(len(R), 'pages')
