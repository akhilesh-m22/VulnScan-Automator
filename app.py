from flask import Flask, render_template, request, jsonify
from vulnscan import run_scan_api
import logging

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def scan():
    data = request.json
    target = data.get('target')
    ports = data.get('ports')
    
    if not target:
        return jsonify({"error": "Target is required"}), 400
        
    try:
        # Ports can be empty string if not provided
        ports_arg = ports if ports and ports.strip() else None
        hosts, duration = run_scan_api(target, ports_arg)
        return jsonify({
            "hosts": hosts,
            "duration": duration,
            "success": True
        })
    except ValueError as ve:
        return jsonify({"error": str(ve), "success": False}), 400
    except Exception as e:
        logging.exception("Scan error")
        return jsonify({"error": str(e), "success": False}), 500

if __name__ == '__main__':
    app.run(debug=True)
