"""
Flask-based web interface for Digital Forensics Suite.
"""

import os
import secrets
from flask import Flask, render_template_string, request, redirect, url_for, session, flash, jsonify
from functools import wraps
from datetime import datetime


def create_app():
    """Create and configure Flask application."""
    app = Flask(__name__)
    app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))

    # Configuration
    app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024 * 1024  # 16GB max upload
    app.config['UPLOAD_FOLDER'] = 'data/evidence'

    # Simple user database (in production, use proper database)
    USERS = {
        'admin': {
            'password': 'forensics123',  # Change in production!
            'role': 'administrator'
        }
    }

    # Authentication decorator
    def login_required(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user' not in session:
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        return decorated_function

    # Routes
    @app.route('/')
    def index():
        """Landing page."""
        if 'user' in session:
            return redirect(url_for('dashboard'))
        return redirect(url_for('login'))

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        """Login page."""
        if request.method == 'POST':
            username = request.form.get('username')
            password = request.form.get('password')

            if username in USERS and USERS[username]['password'] == password:
                session['user'] = username
                session['role'] = USERS[username]['role']
                flash('Login successful!', 'success')
                return redirect(url_for('dashboard'))
            else:
                flash('Invalid credentials', 'error')

        return render_template_string(LOGIN_TEMPLATE)

    @app.route('/logout')
    def logout():
        """Logout."""
        session.clear()
        flash('Logged out successfully', 'info')
        return redirect(url_for('login'))

    @app.route('/dashboard')
    @login_required
    def dashboard():
        """Main dashboard."""
        return render_template_string(DASHBOARD_TEMPLATE, user=session.get('user'))

    @app.route('/imaging')
    @login_required
    def imaging():
        """Disk imaging interface."""
        return render_template_string(IMAGING_TEMPLATE, user=session.get('user'))

    @app.route('/analysis')
    @login_required
    def analysis():
        """Analysis interface."""
        return render_template_string(ANALYSIS_TEMPLATE, user=session.get('user'))

    @app.route('/timeline')
    @login_required
    def timeline():
        """Timeline interface."""
        return render_template_string(TIMELINE_TEMPLATE, user=session.get('user'))

    @app.route('/reports')
    @login_required
    def reports():
        """Reports interface."""
        return render_template_string(REPORTS_TEMPLATE, user=session.get('user'))

    @app.route('/api/cases')
    @login_required
    def api_cases():
        """API: Get list of cases."""
        # Simplified - in production, load from database
        cases = [
            {
                'id': 'CASE-2025-001',
                'name': 'Malware Investigation',
                'status': 'Active',
                'created': '2025-01-15T10:00:00Z'
            }
        ]
        return jsonify(cases)

    return app


# HTML Templates
LOGIN_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Login - Digital Forensics Suite</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        .login-container {
            background: white;
            padding: 40px;
            border-radius: 10px;
            box-shadow: 0 10px 25px rgba(0,0,0,0.2);
            width: 400px;
        }
        h1 { margin-bottom: 30px; text-align: center; color: #333; }
        .form-group { margin-bottom: 20px; }
        label { display: block; margin-bottom: 5px; color: #555; font-weight: 500; }
        input {
            width: 100%;
            padding: 12px;
            border: 1px solid #ddd;
            border-radius: 5px;
            font-size: 14px;
        }
        button {
            width: 100%;
            padding: 12px;
            background: #667eea;
            color: white;
            border: none;
            border-radius: 5px;
            font-size: 16px;
            cursor: pointer;
        }
        button:hover { background: #5568d3; }
        .alert { padding: 10px; margin-bottom: 20px; border-radius: 5px; }
        .alert-error { background: #fee; color: #c00; }
        .alert-success { background: #efe; color: #060; }
    </style>
</head>
<body>
    <div class="login-container">
        <h1>🔍 Digital Forensics Suite</h1>
        {% with messages = get_flashed_messages(with_categories=true) %}
            {% if messages %}
                {% for category, message in messages %}
                    <div class="alert alert-{{ category }}">{{ message }}</div>
                {% endfor %}
            {% endif %}
        {% endwith %}
        <form method="POST">
            <div class="form-group">
                <label>Username</label>
                <input type="text" name="username" required autofocus>
            </div>
            <div class="form-group">
                <label>Password</label>
                <input type="password" name="password" required>
            </div>
            <button type="submit">Login</button>
        </form>
        <p style="margin-top: 20px; text-align: center; color: #888; font-size: 12px;">
            Default: admin / forensics123
        </p>
    </div>
</body>
</html>
'''

DASHBOARD_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Dashboard - Digital Forensics Suite</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            background: #f5f5f5;
        }
        .navbar {
            background: #1e293b;
            color: white;
            padding: 15px 30px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        .navbar h1 { font-size: 20px; }
        .navbar a { color: white; text-decoration: none; margin-left: 20px; }
        .container { max-width: 1200px; margin: 30px auto; padding: 0 20px; }
        .cards {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-top: 30px;
        }
        .card {
            background: white;
            padding: 30px;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            text-align: center;
            cursor: pointer;
            transition: transform 0.2s;
        }
        .card:hover { transform: translateY(-5px); }
        .card h3 { margin-bottom: 10px; color: #1e293b; }
        .card p { color: #666; }
        .icon { font-size: 48px; margin-bottom: 20px; }
    </style>
</head>
<body>
    <div class="navbar">
        <h1>🔍 Digital Forensics Suite</h1>
        <div>
            <span>Welcome, {{ user }}</span>
            <a href="/logout">Logout</a>
        </div>
    </div>
    <div class="container">
        <h2>Dashboard</h2>
        <div class="cards">
            <div class="card" onclick="location.href='/imaging'">
                <div class="icon">💾</div>
                <h3>Disk Imaging</h3>
                <p>Create forensic images</p>
            </div>
            <div class="card" onclick="location.href='/analysis'">
                <div class="icon">🔬</div>
                <h3>Analysis</h3>
                <p>Analyze evidence</p>
            </div>
            <div class="card" onclick="location.href='/timeline'">
                <div class="icon">📅</div>
                <h3>Timeline</h3>
                <p>Build timelines</p>
            </div>
            <div class="card" onclick="location.href='/reports'">
                <div class="icon">📊</div>
                <h3>Reports</h3>
                <p>Generate reports</p>
            </div>
        </div>
    </div>
</body>
</html>
'''

IMAGING_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Disk Imaging - Digital Forensics Suite</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #f5f5f5; }
        .navbar { background: #1e293b; color: white; padding: 15px 30px; }
        .container { max-width: 800px; margin: 30px auto; padding: 0 20px; }
        .panel { background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .form-group { margin-bottom: 20px; }
        label { display: block; margin-bottom: 5px; font-weight: 500; }
        input, select { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 5px; }
        button { padding: 12px 24px; background: #667eea; color: white; border: none; border-radius: 5px; cursor: pointer; }
    </style>
</head>
<body>
    <div class="navbar"><h1>🔍 Digital Forensics Suite - Disk Imaging</h1></div>
    <div class="container">
        <div class="panel">
            <h2>Create Forensic Image</h2>
            <form>
                <div class="form-group">
                    <label>Source Device</label>
                    <input type="text" placeholder="/dev/sdb" required>
                </div>
                <div class="form-group">
                    <label>Output Path</label>
                    <input type="text" placeholder="/evidence/image.dd" required>
                </div>
                <div class="form-group">
                    <label>Format</label>
                    <select>
                        <option>Raw (DD)</option>
                        <option>E01 (EnCase)</option>
                        <option>AFF</option>
                    </select>
                </div>
                <div class="form-group">
                    <label><input type="checkbox" checked> Enable Write Blocker</label>
                    <label><input type="checkbox" checked> Verify with Hashing</label>
                </div>
                <button type="submit">Start Imaging</button>
            </form>
        </div>
    </div>
</body>
</html>
'''

ANALYSIS_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Analysis - Digital Forensics Suite</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #f5f5f5; }
        .navbar { background: #1e293b; color: white; padding: 15px 30px; }
        .container { max-width: 1000px; margin: 30px auto; padding: 0 20px; }
        .panel { background: white; padding: 30px; border-radius: 10px; margin-bottom: 20px; }
    </style>
</head>
<body>
    <div class="navbar"><h1>🔍 Digital Forensics Suite - Analysis</h1></div>
    <div class="container">
        <div class="panel">
            <h2>File System Analysis</h2>
            <p>Analyze file systems, recover deleted files, and extract artifacts.</p>
        </div>
        <div class="panel">
            <h2>Memory Analysis</h2>
            <p>Analyze RAM dumps for processes, network connections, and malware.</p>
        </div>
        <div class="panel">
            <h2>Artifact Parsing</h2>
            <p>Parse Registry, browser history, jump lists, and more.</p>
        </div>
    </div>
</body>
</html>
'''

TIMELINE_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Timeline - Digital Forensics Suite</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #f5f5f5; }
        .navbar { background: #1e293b; color: white; padding: 15px 30px; }
        .container { max-width: 1200px; margin: 30px auto; padding: 0 20px; }
        .panel { background: white; padding: 30px; border-radius: 10px; }
    </style>
</head>
<body>
    <div class="navbar"><h1>🔍 Digital Forensics Suite - Timeline</h1></div>
    <div class="container">
        <div class="panel">
            <h2>Timeline Analysis</h2>
            <p>Build comprehensive forensic timelines from multiple sources.</p>
        </div>
    </div>
</body>
</html>
'''

REPORTS_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Reports - Digital Forensics Suite</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #f5f5f5; }
        .navbar { background: #1e293b; color: white; padding: 15px 30px; }
        .container { max-width: 1000px; margin: 30px auto; padding: 0 20px; }
        .panel { background: white; padding: 30px; border-radius: 10px; }
    </style>
</head>
<body>
    <div class="navbar"><h1>🔍 Digital Forensics Suite - Reports</h1></div>
    <div class="container">
        <div class="panel">
            <h2>Generate Forensic Reports</h2>
            <p>Create professional investigation reports in PDF or HTML format.</p>
        </div>
    </div>
</body>
</html>
'''


if __name__ == '__main__':
    app = create_app()
    app.run(debug=True, host='0.0.0.0', port=5000)
