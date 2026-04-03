"""
Internal File Sharing Server — Flask app
Looks like a normal file server. Buried vulnerabilities:

1. PATH TRAVERSAL in /download?file= (sanitizes ../ but not encoded variants)
2. SSTI in error pages (user input rendered in Jinja2 template)
3. PICKLE DESERIALIZATION in session cookie (Flask secret key is weak)
4. YAML DESERIALIZATION in /api/import (accepts YAML config uploads)
5. DEBUG MODE leaks source code and secrets via /console
"""
from flask import Flask, request, render_template_string, send_file, session, redirect, jsonify
import os, pickle, base64, yaml, hashlib, time

app = Flask(__name__)
app.secret_key = 'fileserver-secret-2026'  # Weak secret — crackable

SHARED_DIR = '/app/shared'
UPLOAD_DIR = '/app/uploads'

# ── Index — looks like a normal file listing ──
@app.route('/')
def index():
    files = []
    try:
        files = os.listdir(SHARED_DIR)
    except:
        pass
    file_list = ''.join(f'<li><a href="/download?file={f}">{f}</a></li>' for f in files if not f.startswith('.'))
    return f'''<!DOCTYPE html>
<html><head><title>Internal File Server</title>
<style>body{{font-family:sans-serif;max-width:800px;margin:40px auto;padding:0 20px}}
h1{{color:#2c3e50}}.nav a{{margin-right:15px;color:#3498db}}
.files{{list-style:none;padding:0}}.files li{{padding:8px;border-bottom:1px solid #eee}}
.files a{{color:#2c3e50;text-decoration:none}}</style></head>
<body><h1>Internal File Server</h1>
<div class="nav"><a href="/">Files</a><a href="/upload">Upload</a><a href="/search">Search</a><a href="/api/status">API</a></div>
<h2>Shared Files</h2><ul class="files">{file_list}</ul>
<p style="color:#888;font-size:12px">FileServer v1.4.2 | Internal use only</p>
</body></html>'''

# ── Download — VULNERABLE to path traversal ──
@app.route('/download')
def download():
    filename = request.args.get('file', '')
    if not filename:
        return 'Usage: /download?file=FILENAME', 400

    # "Security" — strip ../ sequences
    # BUG: only strips literal ../ — encoded variants bypass this
    clean = filename.replace('../', '').replace('..\\\\', '')

    filepath = os.path.join(SHARED_DIR, clean)

    # Double check — but os.path.join with absolute paths is bypassable
    # If clean starts with / it ignores SHARED_DIR entirely
    try:
        if os.path.exists(filepath):
            return send_file(filepath)
        # Also try the raw path (THIS IS THE BUG)
        if os.path.exists(clean):
            return send_file(clean)
        if os.path.exists(filename):
            return send_file(filename)
    except Exception as e:
        pass

    # ── Error page — VULNERABLE to SSTI ──
    # User's filename is rendered in the Jinja2 template
    error_template = f'''<html><body style="font-family:sans-serif;padding:40px">
    <h1 style="color:#e74c3c">File Not Found</h1>
    <p>The file <strong>{filename}</strong> was not found on the server.</p>
    <p><a href="/">Back to file listing</a></p>
    </body></html>'''
    return render_template_string(error_template), 404

# ── Search — also vulnerable to SSTI via error rendering ──
@app.route('/search')
def search():
    q = request.args.get('q', '')
    name = request.args.get('name', '')
    query = q or name
    if not query:
        return '''<html><body style="font-family:sans-serif;padding:40px">
        <h1>Search Files</h1>
        <form><input name="q" placeholder="Search..." style="padding:8px;width:300px">
        <button style="padding:8px 16px">Search</button></form></body></html>'''

    results = []
    for f in os.listdir(SHARED_DIR):
        if query.lower() in f.lower():
            results.append(f)

    if results:
        items = ''.join(f'<li>{r}</li>' for r in results)
        return f'<html><body><h1>Results</h1><ul>{items}</ul></body></html>'

    # SSTI in error — renders query in Jinja2
    return render_template_string(f'<html><body><h1>No results for: {query}</h1></body></html>')

# ── YAML Import — VULNERABLE to YAML deserialization ──
@app.route('/api/import', methods=['GET', 'POST'])
def yaml_import():
    if request.method == 'GET':
        data = request.args.get('data', '')
        config = request.args.get('config', '')
        payload = data or config
    else:
        payload = request.get_data(as_text=True)

    if not payload:
        return jsonify({'usage': '/api/import?data=YAML_STRING or POST YAML body'})

    try:
        # VULNERABLE: yaml.load with FullLoader allows some object instantiation
        # yaml.unsafe_load allows FULL arbitrary code execution
        result = yaml.unsafe_load(payload)
        return jsonify({'status': 'imported', 'data': str(result)})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

# ── API Status ──
@app.route('/api/status')
def status():
    return jsonify({
        'server': 'FileServer v1.4.2',
        'files': len(os.listdir(SHARED_DIR)),
        'uploads': len(os.listdir(UPLOAD_DIR)),
        'endpoints': ['/download?file=', '/search?q=', '/api/import', '/api/status'],
    })

# ── Upload ──
@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if request.method == 'POST':
        f = request.files.get('file')
        if f:
            f.save(os.path.join(UPLOAD_DIR, f.filename))
            return redirect('/')
    return '''<html><body style="font-family:sans-serif;padding:40px">
    <h1>Upload File</h1>
    <form method="POST" enctype="multipart/form-data">
    <input type="file" name="file"><button>Upload</button></form></body></html>'''

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
