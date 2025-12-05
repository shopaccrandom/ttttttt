from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS
from datetime import datetime, timedelta
import sqlite3
import hashlib
import os
import threading

app = Flask(__name__)
CORS(app)

# Database setup
def init_db():
    conn = sqlite3.connect('keys.db')
    c = conn.cursor()
    
    # Create tables
    c.execute('''CREATE TABLE IF NOT EXISTS keys
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  key_value TEXT UNIQUE NOT NULL,
                  ip_address TEXT,
                  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                  expires_at TIMESTAMP,
                  is_active INTEGER DEFAULT 1,
                  last_used TIMESTAMP)''')
    
    c.execute('''CREATE TABLE IF NOT EXISTS ip_limits
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  ip_address TEXT UNIQUE NOT NULL,
                  key_id INTEGER,
                  last_request TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                  request_count INTEGER DEFAULT 0,
                  FOREIGN KEY (key_id) REFERENCES keys(id))''')
    
    c.execute('''CREATE TABLE IF NOT EXISTS admin_users
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  username TEXT UNIQUE NOT NULL,
                  password_hash TEXT NOT NULL)''')
    
    # Create default admin user (password: admin123)
    password_hash = hashlib.sha256('admin123'.encode()).hexdigest()
    try:
        c.execute("INSERT OR IGNORE INTO admin_users (username, password_hash) VALUES (?, ?)",
                  ('admin', password_hash))
    except:
        pass
    
    conn.commit()
    conn.close()

init_db()

# Helper functions
def get_db_connection():
    conn = sqlite3.connect('keys.db')
    conn.row_factory = sqlite3.Row
    return conn

def generate_key():
    """Generate a unique key"""
    import secrets
    import string
    
    while True:
        # Generate 16-character key with format XXXX-XXXX-XXXX-XXXX
        chars = string.ascii_uppercase + string.digits
        segments = []
        for _ in range(4):
            segments.append(''.join(secrets.choice(chars) for _ in range(4)))
        key = '-'.join(segments)
        
        # Check if key already exists
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("SELECT id FROM keys WHERE key_value = ?", (key,))
        if not c.fetchone():
            conn.close()
            return key
        conn.close()

def cleanup_expired_keys():
    """Clean up expired keys"""
    conn = get_db_connection()
    c = conn.cursor()
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    c.execute("UPDATE keys SET is_active = 0 WHERE expires_at < ? AND is_active = 1", (now,))
    conn.commit()
    conn.close()

# Routes
@app.route('/')
def home():
    return jsonify({
        'status': 'online',
        'message': 'Key Management Server is running',
        'endpoints': {
            'get_key': '/get_key (POST)',
            'validate_key': '/validate_key (POST)',
            'admin_login': '/admin/login (POST)',
            'admin_stats': '/admin/stats (GET)',
            'admin_keys': '/admin/keys (GET)'
        }
    })

@app.route('/get_key', methods=['POST'])
def get_key():
    """Generate a new key for the requesting IP"""
    ip_address = request.headers.get('X-Forwarded-For', request.remote_addr)
    if ',' in ip_address:
        ip_address = ip_address.split(',')[0].strip()
    
    conn = get_db_connection()
    c = conn.cursor()
    
    # Check if IP already has an active key
    c.execute('''SELECT k.key_value, k.expires_at FROM keys k
                 JOIN ip_limits i ON k.id = i.key_id
                 WHERE i.ip_address = ? AND k.is_active = 1 
                 AND (k.expires_at IS NULL OR k.expires_at > datetime('now'))''',
              (ip_address,))
    existing_key = c.fetchone()
    
    if existing_key:
        conn.close()
        return jsonify({
            'status': 'error',
            'message': 'IP already has an active key',
            'key': existing_key['key_value'],
            'expires_at': existing_key['expires_at']
        }), 400
    
    # Generate new key
    key_value = generate_key()
    expires_at = (datetime.now() + timedelta(days=30)).strftime('%Y-%m-%d %H:%M:%S')
    
    # Insert key
    c.execute("INSERT INTO keys (key_value, ip_address, expires_at) VALUES (?, ?, ?)",
              (key_value, ip_address, expires_at))
    key_id = c.lastrowid
    
    # Update IP limits
    c.execute('''INSERT OR REPLACE INTO ip_limits (ip_address, key_id, last_request, request_count)
                 VALUES (?, ?, datetime('now'), COALESCE((SELECT request_count FROM ip_limits WHERE ip_address = ?), 0) + 1)''',
              (ip_address, key_id, ip_address))
    
    conn.commit()
    conn.close()
    
    return jsonify({
        'status': 'success',
        'message': 'Key generated successfully',
        'key': key_value,
        'expires_at': expires_at
    })

@app.route('/validate_key', methods=['POST'])
def validate_key():
    """Validate a key"""
    data = request.get_json()
    if not data or 'key' not in data:
        return jsonify({'status': 'error', 'message': 'Key is required'}), 400
    
    key_value = data['key']
    ip_address = request.headers.get('X-Forwarded-For', request.remote_addr)
    if ',' in ip_address:
        ip_address = ip_address.split(',')[0].strip()
    
    conn = get_db_connection()
    c = conn.cursor()
    
    # Check key
    c.execute('''SELECT k.*, i.ip_address as registered_ip FROM keys k
                 LEFT JOIN ip_limits i ON k.id = i.key_id
                 WHERE k.key_value = ? AND k.is_active = 1''', (key_value,))
    key_data = c.fetchone()
    
    if not key_data:
        conn.close()
        return jsonify({'status': 'error', 'message': 'Invalid key'}), 401
    
    # Check expiration
    if key_data['expires_at'] and datetime.strptime(key_data['expires_at'], '%Y-%m-%d %H:%M:%S') < datetime.now():
        conn.close()
        return jsonify({'status': 'error', 'message': 'Key has expired'}), 401
    
    # Check IP restriction (if key has registered IP)
    if key_data['registered_ip'] and key_data['registered_ip'] != ip_address:
        conn.close()
        return jsonify({'status': 'error', 'message': 'Key is bound to different IP'}), 401
    
    # Update last used time
    c.execute("UPDATE keys SET last_used = datetime('now') WHERE id = ?", (key_data['id'],))
    conn.commit()
    conn.close()
    
    return jsonify({
        'status': 'success',
        'message': 'Key is valid',
        'expires_at': key_data['expires_at']
    })

# Admin routes
@app.route('/admin/login', methods=['POST'])
def admin_login():
    """Admin login"""
    data = request.get_json()
    if not data or 'username' not in data or 'password' not in data:
        return jsonify({'status': 'error', 'message': 'Username and password required'}), 400
    
    username = data['username']
    password = data['password']
    password_hash = hashlib.sha256(password.encode()).hexdigest()
    
    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT id FROM admin_users WHERE username = ? AND password_hash = ?",
              (username, password_hash))
    user = c.fetchone()
    conn.close()
    
    if user:
        return jsonify({'status': 'success', 'message': 'Login successful'})
    else:
        return jsonify({'status': 'error', 'message': 'Invalid credentials'}), 401

@app.route('/admin/stats', methods=['GET'])
def admin_stats():
    """Get system statistics"""
    conn = get_db_connection()
    c = conn.cursor()
    
    # Get counts
    c.execute("SELECT COUNT(*) as total FROM keys")
    total_keys = c.fetchone()['total']
    
    c.execute("SELECT COUNT(*) as active FROM keys WHERE is_active = 1 AND (expires_at IS NULL OR expires_at > datetime('now'))")
    active_keys = c.fetchone()['active']
    
    c.execute("SELECT COUNT(*) as expired FROM keys WHERE is_active = 1 AND expires_at < datetime('now')")
    expired_keys = c.fetchone()['expired']
    
    c.execute("SELECT COUNT(DISTINCT ip_address) as unique_ips FROM ip_limits")
    unique_ips = c.fetchone()['unique_ips']
    
    # Get recent keys
    c.execute('''SELECT key_value, ip_address, created_at, expires_at, is_active, last_used
                 FROM keys ORDER BY created_at DESC LIMIT 10''')
    recent_keys = c.fetchall()
    
    conn.close()
    
    return jsonify({
        'stats': {
            'total_keys': total_keys,
            'active_keys': active_keys,
            'expired_keys': expired_keys,
            'unique_ips': unique_ips
        },
        'recent_keys': [
            dict(row) for row in recent_keys
        ]
    })

@app.route('/admin/keys', methods=['GET', 'POST', 'DELETE'])
def manage_keys():
    """Manage keys (admin only)"""
    if request.method == 'GET':
        # Get all keys
        conn = get_db_connection()
        c = conn.cursor()
        c.execute('''SELECT k.*, i.ip_address as registered_ip 
                     FROM keys k LEFT JOIN ip_limits i ON k.id = i.key_id
                     ORDER BY k.created_at DESC''')
        keys = c.fetchall()
        conn.close()
        
        return jsonify({'keys': [dict(row) for row in keys]})
    
    elif request.method == 'POST':
        # Create new key manually
        data = request.get_json()
        days_valid = data.get('days', 30)
        
        key_value = generate_key()
        expires_at = (datetime.now() + timedelta(days=days_valid)).strftime('%Y-%m-%d %H:%M:%S')
        
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("INSERT INTO keys (key_value, expires_at) VALUES (?, ?)",
                  (key_value, expires_at))
        conn.commit()
        conn.close()
        
        return jsonify({
            'status': 'success',
            'message': 'Key created',
            'key': key_value,
            'expires_at': expires_at
        })
    
    elif request.method == 'DELETE':
        # Delete a key
        data = request.get_json()
        key_id = data.get('key_id')
        
        conn = get_db_connection()
        c = conn.cursor()
        c.execute("DELETE FROM keys WHERE id = ?", (key_id,))
        conn.commit()
        conn.close()
        
        return jsonify({'status': 'success', 'message': 'Key deleted'})

@app.route('/admin/panel')
def admin_panel():
    """Simple admin panel HTML"""
    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Key Management Admin Panel</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; }
            .container { max-width: 1200px; margin: 0 auto; }
            .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin-bottom: 30px; }
            .stat-card { background: #f5f5f5; padding: 20px; border-radius: 8px; text-align: center; }
            .stat-value { font-size: 24px; font-weight: bold; color: #333; }
            .stat-label { color: #666; margin-top: 5px; }
            table { width: 100%; border-collapse: collapse; margin-top: 20px; }
            th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
            th { background-color: #f2f2f2; }
            .btn { padding: 10px 20px; background: #007bff; color: white; border: none; border-radius: 4px; cursor: pointer; }
            .btn:hover { background: #0056b3; }
            .form-group { margin-bottom: 15px; }
            input { padding: 8px; width: 200px; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Key Management Admin Panel</h1>
            
            <div id="stats" class="stats">
                <!-- Stats will be loaded here -->
            </div>
            
            <div>
                <h2>Generate New Key</h2>
                <div class="form-group">
                    <label>Days Valid: </label>
                    <input type="number" id="days" value="30" min="1" max="365">
                    <button class="btn" onclick="generateKey()">Generate Key</button>
                </div>
                <div id="keyResult"></div>
            </div>
            
            <div>
                <h2>All Keys</h2>
                <button class="btn" onclick="loadKeys()">Refresh Keys</button>
                <table id="keysTable">
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Key</th>
                            <th>IP</th>
                            <th>Created</th>
                            <th>Expires</th>
                            <th>Status</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody id="keysBody">
                        <!-- Keys will be loaded here -->
                    </tbody>
                </table>
            </div>
        </div>
        
        <script>
            let authToken = null;
            
            function login() {
                const username = prompt('Username:');
                const password = prompt('Password:');
                
                fetch('/admin/login', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({username, password})
                })
                .then(res => res.json())
                .then(data => {
                    if (data.status === 'success') {
                        authToken = 'authenticated';
                        alert('Login successful!');
                        loadStats();
                        loadKeys();
                    } else {
                        alert('Login failed!');
                    }
                });
            }
            
            function loadStats() {
                fetch('/admin/stats')
                .then(res => res.json())
                .then(data => {
                    const stats = data.stats;
                    document.getElementById('stats').innerHTML = `
                        <div class="stat-card">
                            <div class="stat-value">${stats.total_keys}</div>
                            <div class="stat-label">Total Keys</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value">${stats.active_keys}</div>
                            <div class="stat-label">Active Keys</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value">${stats.expired_keys}</div>
                            <div class="stat-label">Expired Keys</div>
                        </div>
                        <div class="stat-card">
                            <div class="stat-value">${stats.unique_ips}</div>
                            <div class="stat-label">Unique IPs</div>
                        </div>
                    `;
                });
            }
            
            function generateKey() {
                const days = document.getElementById('days').value;
                
                fetch('/admin/keys', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({days: parseInt(days)})
                })
                .then(res => res.json())
                .then(data => {
                    if (data.status === 'success') {
                        document.getElementById('keyResult').innerHTML = `
                            <div style="background: #d4edda; padding: 15px; margin: 10px 0; border-radius: 5px;">
                                <strong>New Key Generated:</strong><br>
                                Key: ${data.key}<br>
                                Expires: ${data.expires_at}
                            </div>
                        `;
                        loadStats();
                        loadKeys();
                    }
                });
            }
            
            function loadKeys() {
                fetch('/admin/keys')
                .then(res => res.json())
                .then(data => {
                    const tbody = document.getElementById('keysBody');
                    tbody.innerHTML = '';
                    
                    data.keys.forEach(key => {
                        const row = document.createElement('tr');
                        const status = key.is_active ? 
                            (new Date(key.expires_at) > new Date() ? 'Active' : 'Expired') : 
                            'Inactive';
                        const statusColor = status === 'Active' ? 'green' : status === 'Expired' ? 'orange' : 'red';
                        
                        row.innerHTML = `
                            <td>${key.id}</td>
                            <td><code>${key.key_value}</code></td>
                            <td>${key.ip_address || 'N/A'}</td>
                            <td>${key.created_at}</td>
                            <td>${key.expires_at}</td>
                            <td style="color: ${statusColor}">${status}</td>
                            <td>
                                <button onclick="deleteKey(${key.id})" style="background: #dc3545;">Delete</button>
                            </td>
                        `;
                        tbody.appendChild(row);
                    });
                });
            }
            
            function deleteKey(keyId) {
                if (confirm('Delete this key?')) {
                    fetch('/admin/keys', {
                        method: 'DELETE',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({key_id: keyId})
                    })
                    .then(() => {
                        loadStats();
                        loadKeys();
                    });
                }
            }
            
            // Auto login with default credentials on page load
            window.onload = function() {
                login();
            };
        </script>
    </body>
    </html>
    '''
    return html

# Schedule cleanup
def schedule_cleanup():
    cleanup_expired_keys()
    # Run every hour
    threading.Timer(3600, schedule_cleanup).start()

# Start cleanup scheduler
schedule_cleanup()

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)