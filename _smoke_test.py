import subprocess, time, sys

# Launch streamlit
proc = subprocess.Popen(
    [sys.executable, '-m', 'streamlit', 'run', 'src/app.py',
     '--server.headless', 'true', '--server.port', '8502'],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
)

# Wait for startup
time.sleep(10)

import urllib.request, json

errors = []

# Test 1: Health endpoint
try:
    resp = urllib.request.urlopen('http://localhost:8502/_stcore/health', timeout=5)
    print(f'Health: {resp.status} OK')
except Exception as e:
    errors.append(f'Health check failed: {e}')
    print(f'Health: FAILED — {e}')

# Test 2: Main page
try:
    resp = urllib.request.urlopen('http://localhost:8502/', timeout=10)
    html = resp.read().decode('utf-8', errors='replace')
    print(f'Main page: {resp.status} ({len(html)} bytes)')

    # Check for Python errors in HTML
    for err_type in ['KeyError', 'TypeError', 'ValueError', 'AttributeError', 'IndexError']:
        if err_type in html:
            # Extract context around the error
            idx = html.find(err_type)
            snippet = html[max(0,idx-100):idx+200]
            errors.append(f'{err_type} found in HTML: ...{snippet}...')
            print(f'ERROR: {err_type} found in rendered HTML!')

    # Check for our content
    if 'Mini-SOC' in html:
        print('Dashboard title: FOUND')
    else:
        errors.append('Dashboard title not found in HTML')
        print('Dashboard title: MISSING')

    if 'streamlit' in html.lower():
        print('Streamlit JS: FOUND')
    else:
        errors.append('Streamlit JS not found')
        print('Streamlit JS: MISSING')

except Exception as e:
    errors.append(f'Main page failed: {e}')
    print(f'Main page: FAILED — {e}')

# Test 3: _stcore endpoints that Streamlit uses
for endpoint in ['/health', '/message', '/component']:
    try:
        resp = urllib.request.urlopen(f'http://localhost:8502/_stcore{endpoint}', timeout=3)
        print(f'_stcore{endpoint}: {resp.status}')
    except Exception as e:
        print(f'_stcore{endpoint}: {type(e).__name__}')

proc.terminate()
proc.wait(timeout=5)

print(f'\n{"="*60}')
if errors:
    print(f'FAILURES ({len(errors)}):')
    for e in errors:
        print(f'  ❌ {e}')
else:
    print('ALL STREAMLIT CHECKS PASSED ✅')
