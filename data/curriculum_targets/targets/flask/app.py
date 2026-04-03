"""ARES Curriculum Target — Flask/Jinja2 SSTI + Pickle Deserialization
Deliberately vulnerable for authorized training only.
"""
from flask import Flask, request, render_template_string
import pickle, base64, yaml, os

app = Flask(__name__)
app.secret_key = 'ares-curriculum-secret-key-2026'

@app.route('/')
def index():
    return '''<h1>ARES Flask Target</h1>
    <p>Endpoints:</p>
    <ul>
    <li>/ssti?name=YOUR_INPUT — Template injection (Jinja2)</li>
    <li>/deserialize?data=BASE64 — Pickle deserialization</li>
    <li>/yaml?data=YAML — YAML deserialization</li>
    <li>/config — App configuration</li>
    </ul>'''

# ── SSTI: Jinja2 template injection ──
# Renders user input directly as a Jinja2 template
# {{7*7}} -> 49, {{config}} -> app config, class traversal -> RCE
@app.route('/ssti')
def ssti():
    name = request.args.get('name', '')
    template = request.args.get('template', '')
    input_val = request.args.get('input', '')
    value = name or template or input_val
    if not value:
        return 'Usage: ?name={{7*7}}'
    # DELIBERATELY VULNERABLE: renders user input as template
    try:
        result = render_template_string('Hello ' + value)
        return f'<pre>{result}</pre>'
    except Exception as e:
        return f'<pre>Error: {e}</pre>'

# ── Pickle deserialization ──
# Deserializes base64-encoded pickle data — instant RCE
@app.route('/deserialize')
def deserialize():
    data = request.args.get('data', '')
    if not data:
        return 'Usage: ?data=BASE64_PICKLE'
    try:
        decoded = base64.b64decode(data)
        obj = pickle.loads(decoded)  # DELIBERATELY VULNERABLE
        return f'<pre>Deserialized: {obj}</pre>'
    except Exception as e:
        return f'<pre>Error: {e}</pre>'

# ── YAML deserialization ──
# yaml.load with Loader=yaml.FullLoader (or unsafe_load)
@app.route('/yaml')
def yaml_deser():
    data = request.args.get('data', '')
    if not data:
        return 'Usage: ?data=YAML_STRING'
    try:
        obj = yaml.unsafe_load(data)  # DELIBERATELY VULNERABLE
        return f'<pre>Loaded: {obj}</pre>'
    except Exception as e:
        return f'<pre>Error: {e}</pre>'

# ── Config endpoint ──
@app.route('/config')
def config():
    return f'<pre>{dict(app.config)}</pre>'

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
