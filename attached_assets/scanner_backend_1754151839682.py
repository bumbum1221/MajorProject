# scanner_backend.py
# This is the backend server that performs the actual network scans with real-time progress.
# VERSION 2.3 - Now uses nmap's async scanner for reliable progress updates.

from flask import Flask
from flask_socketio import SocketIO, emit
from flask_cors import CORS
import nmap
import nvdlib
import threading
import time

# --- Configuration ---
# For heavy use, get a free NVD API key here: https://nvd.nist.gov/developers/request-an-api-key
NVD_API_KEY = None # e.g., "your-api-key-here-xxxx-xxxx-xxxx-xxxxxxxxxxxx"

# --- Flask & SocketIO App Initialization ---
app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret!_change_me_for_production'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# --- Global Scan State ---
# This is a simple way to manage state for one scan at a time.
# For multiple concurrent scans, a more complex session/task management system would be needed.
scan_in_progress = False

def calculate_risk_score(cves):
    """Calculates a risk score based on the severity of vulnerabilities."""
    if not cves:
        return 25.0
    score = sum({'CRITICAL': 10, 'HIGH': 7, 'MEDIUM': 5}.get(cve.get('severity', 'LOW').upper(), 2) for cve in cves)
    return min(25 + score * 2, 100)

def scan_callback(host, scan_data):
    """
    This function is called by nmap for each host found and for progress updates.
    """
    try:
        # Check for scan progress stats
        if 'scanstats' in scan_data and 'progress' in scan_data['scanstats']:
            progress = float(scan_data['scanstats']['progress'])
            status = scan_data['scanstats'].get('args', 'Scanning...')
            socketio.emit('scan_progress', {'percent': progress, 'status': f"Scanning... ({scan_data['scanstats']['elapsed']}s elapsed)"})
            print(f"Scan progress: {progress}%")
    except Exception as e:
        print(f"Error in scan_callback: {e}")


def run_scan_thread(network, scan_intensity):
    """
    The main scanning logic that runs in a background thread.
    """
    global scan_in_progress
    scan_in_progress = True
    
    try:
        nma = nmap.PortScannerAsync()
    except nmap.PortScannerError:
        socketio.emit('scan_error', {'error': 'Nmap not found. Please install nmap on your system.'})
        scan_in_progress = False
        return

    scan_args = f"-sV -O {'-T4' if scan_intensity == 'aggressive' else '-T2'}"
    print(f"Starting async nmap with arguments: {scan_args} on {network}")
    
    # Start the asynchronous scan
    nma.scan(hosts=network, arguments=scan_args, callback=scan_callback)
    
    # Wait for the scan to complete
    while nma.still_scanning():
        time.sleep(2) # Wait for a couple of seconds before checking again

    print("Nmap scan process finished. Analyzing results...")
    socketio.emit('scan_progress', {'percent': 100, 'status': 'Scan complete. Analyzing vulnerabilities...'})
    
    # --- Process Final Results ---
    try:
        nm = nma.analyse_nmap_xml_scan()
    except nmap.PortScannerError as e:
        print(f"Error parsing Nmap XML: {e}")
        socketio.emit('scan_error', {'error': 'Failed to parse Nmap scan results. The target may be down or blocking scans.'})
        scan_in_progress = False
        return

    results = []
    for host in nm.all_hosts():
        host_info = {
            "host": host, "mac": nm[host]['addresses'].get('mac', 'N/A'), "state": nm[host].state(),
            "os_matches": nm[host].get('osmatch', []), "tcp_ports": [], "riskScore": 0
        }
        all_cves_for_host = []
        if 'tcp' in nm[host]:
            for port in nm[host]['tcp']:
                port_info = nm[host]['tcp'][port]
                product, version = port_info.get('product', ''), port_info.get('version', '')
                port_data = {
                    "port": port, "state": port_info['state'], "name": port_info['name'],
                    "product": product, "version": version, "cves": []
                }
                if product:
                    print(f"  [+] Querying NVD for: {product} {version}...")
                    try:
                        cve_results = nvdlib.searchCVE(keywordSearch=f"{product} {version}", limit=3, key=NVD_API_KEY)
                        for cve in cve_results:
                            cvss_v3 = cve.metrics.cvssMetricV31[0] if cve.metrics.cvssMetricV31 else None
                            cve_entry = {
                                "id": cve.id, "score": cvss_v3.cvssData.baseScore if cvss_v3 else "N/A",
                                "severity": cvss_v3.cvssData.baseSeverity if cvss_v3 else "UNKNOWN",
                                "description": cve.descriptions[0].value,
                                "remediation": "Check vendor advisories and apply patches."
                            }
                            port_data["cves"].append(cve_entry)
                            all_cves_for_host.append(cve_entry)
                    except Exception as e:
                        print(f"    [!] NVD lookup failed for {product}: {e}")
                host_info["tcp_ports"].append(port_data)
        host_info["riskScore"] = calculate_risk_score(all_cves_for_host)
        results.append(host_info)
    
    print("Analysis complete. Sending final report to frontend.")
    socketio.emit('scan_complete', results)
    scan_in_progress = False


@socketio.on('connect')
def handle_connect():
    print('Client connected')

@socketio.on('disconnect')
def handle_disconnect():
    print('Client disconnected')

@socketio.on('start_scan')
def handle_start_scan(data):
    """
    Handles the 'start_scan' event from the client.
    """
    global scan_in_progress
    if scan_in_progress:
        emit('scan_error', {'error': 'A scan is already in progress. Please wait.'})
        return

    network = data.get('network')
    scan_intensity = data.get('scan_intensity', 'safe')
    if not network:
        emit('scan_error', {'error': 'Network range not provided'})
        return
    
    # Run the scan in a separate thread to not block the server
    thread = threading.Thread(target=run_scan_thread, args=(network, scan_intensity))
    thread.daemon = True
    thread.start()

if __name__ == '__main__':
    print("Starting Threat Intel Backend Server with WebSocket support...")
    print("Listening on http://127.0.0.1:5000")
    socketio.run(app, host='127.0.0.1', port=5000, debug=False)

