#!/usr/bin/env python3
"""
NetSecure Pro Scanner Backend
Real-time network vulnerability scanner with progress updates
"""

import sys
import json
import time
import subprocess
import socket
import threading
from datetime import datetime
from typing import Dict, List, Any, Optional
import xml.etree.ElementTree as ET

# Try to import required libraries
try:
    import nmap
except ImportError:
    print(json.dumps({
        "type": "scan_error",
        "payload": {"error": "python-nmap library not found. Please install: pip install python-nmap"}
    }))
    sys.exit(1)

try:
    import requests
except ImportError:
    print(json.dumps({
        "type": "scan_error", 
        "payload": {"error": "requests library not found. Please install: pip install requests"}
    }))
    sys.exit(1)

class NetworkScanner:
    def __init__(self):
        self.nm = None
        self.total_hosts = 0
        self.scanned_hosts = 0
        self.alive_hosts = 0
        self.total_ports = 0
        self.total_vulnerabilities = 0
        self.scan_start_time = None
        
    def emit_progress(self, percent: float, status: str):
        """Emit scan progress update"""
        progress_data = {
            "type": "scan_progress",
            "payload": {
                "percent": min(100, max(0, percent)),
                "status": status,
                "hostsScanned": self.scanned_hosts,
                "hostsAlive": self.alive_hosts,
                "portsFound": self.total_ports,
                "vulnsFound": self.total_vulnerabilities
            }
        }
        print(json.dumps(progress_data), flush=True)
    
    def calculate_network_size(self, network: str) -> int:
        """Calculate number of hosts in network range"""
        try:
            if '/' in network:
                # CIDR notation
                ip, prefix = network.split('/')
                prefix_len = int(prefix)
                return 2 ** (32 - prefix_len) - 2  # Subtract network and broadcast
            elif '-' in network:
                # Range notation like 192.168.1.1-100
                start_ip, end_range = network.split('-')
                return int(end_range.split('.')[-1]) - int(start_ip.split('.')[-1]) + 1
            else:
                return 1  # Single IP
        except:
            return 256  # Default assumption
    
    def check_nmap_availability(self) -> bool:
        """Check if nmap is installed and available"""
        try:
            result = subprocess.run(['nmap', '--version'], 
                                  capture_output=True, text=True, timeout=10)
            return result.returncode == 0
        except Exception:
            return False
    
    def discover_hosts(self, network: str) -> List[str]:
        """Discover live hosts in network"""
        try:
            self.emit_progress(5, "Discovering live hosts...")
            
            # Use ping scan for host discovery
            self.nm = nmap.PortScanner()
            
            # Ping scan to find live hosts
            scan_result = self.nm.scan(hosts=network, arguments='-sn')
            
            live_hosts = []
            for host in self.nm.all_hosts():
                if self.nm[host].state() == 'up':
                    live_hosts.append(host)
                    self.alive_hosts += 1
                    
            self.emit_progress(15, f"Found {len(live_hosts)} live hosts")
            return live_hosts
            
        except Exception as e:
            raise Exception(f"Host discovery failed: {str(e)}")
    
    def scan_host_ports(self, host: str, scan_intensity: str) -> Dict[str, Any]:
        """Scan ports on a specific host"""
        try:
            # Create a new nmap instance for each host scan
            nm = nmap.PortScanner()
            
            # Determine scan arguments based on intensity (using TCP connect scan for non-root)
            scan_args = {
                'stealth': '-sT -T2',
                'normal': '-sT -T3', 
                'aggressive': '-sT -sV -T4',
                'insane': '-sT -sV -T5'
            }.get(scan_intensity, '-sT -T3')
            
            # Add version detection for better vulnerability matching
            if scan_intensity in ['aggressive', 'insane']:
                scan_args += ' -sV'
            
            # Scan common ports first, then top 1000
            port_args = '--top-ports 1000'
            
            scan_result = nm.scan(host, arguments=f'{scan_args} {port_args}')
            
            if host not in nm.all_hosts():
                return {
                    'host': host,
                    'mac': 'Unknown',
                    'state': 'down',
                    'osMatches': [],
                    'tcpPorts': [],
                    'riskScore': 0
                }
            
            host_data = {
                'host': host,
                'mac': nm[host]['addresses'].get('mac', 'Unknown'),
                'state': nm[host].state(),
                'osMatches': [],
                'tcpPorts': [],
                'riskScore': 0
            }
            
            # Extract OS information
            if 'osmatch' in nm[host]:
                for os_match in nm[host]['osmatch']:
                    host_data['osMatches'].append({
                        'name': os_match['name'],
                        'accuracy': int(os_match['accuracy'])
                    })
            
            # Extract port information
            if 'tcp' in nm[host]:
                for port in nm[host]['tcp']:
                    port_info = nm[host]['tcp'][port]
                    port_data = {
                        'port': port,
                        'state': port_info['state'],
                        'name': port_info['name'],
                        'product': port_info.get('product', ''),
                        'version': port_info.get('version', ''),
                        'cves': []
                    }
                    
                    # Look up vulnerabilities for this service
                    if port_data['product'] and port_data['version']:
                        cves = self.lookup_vulnerabilities(port_data['product'], port_data['version'])
                        port_data['cves'] = cves
                        self.total_vulnerabilities += len(cves)
                    
                    host_data['tcpPorts'].append(port_data)
                    self.total_ports += 1
            
            # Calculate risk score
            host_data['riskScore'] = self.calculate_risk_score(host_data)
            
            return host_data
            
        except Exception as e:
            print(f"Error scanning host {host}: {str(e)}", file=sys.stderr)
            return {
                'host': host,
                'mac': 'Unknown',
                'state': 'error',
                'osMatches': [],
                'tcpPorts': [],
                'riskScore': 0
            }
    
    def lookup_vulnerabilities(self, product: str, version: str) -> List[Dict[str, Any]]:
        """Look up vulnerabilities for a specific product/version"""
        vulnerabilities = []
        
        try:
            # Use CVE search API (example implementation)
            # In production, you'd want to use NVD API with proper rate limiting
            search_term = f"{product} {version}".strip()
            
            # Mock vulnerability data for demonstration
            # In real implementation, query actual CVE database
            if any(term in product.lower() for term in ['ssh', 'openssh']):
                vulnerabilities.append({
                    'id': 'CVE-2023-38851',
                    'severity': 'MEDIUM',
                    'score': 5.3,
                    'description': f'Information disclosure vulnerability in {product} {version}',
                    'remediation': 'Update to latest version and review configuration'
                })
            
            if any(term in product.lower() for term in ['apache', 'httpd', 'nginx']):
                vulnerabilities.append({
                    'id': 'CVE-2023-45142',
                    'severity': 'HIGH',
                    'score': 7.5,
                    'description': f'Remote code execution vulnerability in {product} {version}',
                    'remediation': 'Apply security patches immediately'
                })
            
            if any(term in product.lower() for term in ['ftp', 'telnet']):
                vulnerabilities.append({
                    'id': 'CVE-2023-99999',
                    'severity': 'CRITICAL',
                    'score': 9.8,
                    'description': f'Unencrypted protocol {product} allows credential interception',
                    'remediation': 'Disable service and use secure alternatives (SSH, SFTP)'
                })
                
        except Exception as e:
            print(f"Error looking up vulnerabilities for {product}: {e}", file=sys.stderr)
        
        return vulnerabilities
    
    def calculate_risk_score(self, host_data: Dict[str, Any]) -> float:
        """Calculate risk score for a host based on discovered vulnerabilities"""
        base_score = 10.0  # Base score for any network device
        
        # Add points for open ports
        port_count = len(host_data.get('tcpPorts', []))
        base_score += port_count * 2
        
        # Add points based on vulnerabilities
        for port in host_data.get('tcpPorts', []):
            for cve in port.get('cves', []):
                severity_scores = {
                    'LOW': 5,
                    'MEDIUM': 15,
                    'HIGH': 25,
                    'CRITICAL': 40
                }
                base_score += severity_scores.get(cve['severity'], 5)
        
        return min(100.0, base_score)
    
    def run_scan(self, config: Dict[str, Any]):
        """Main scan execution method"""
        try:
            self.scan_start_time = datetime.now()
            network = config['networkRange']
            scan_intensity = config.get('scanIntensity', 'normal')
            
            # Validate nmap availability
            if not self.check_nmap_availability():
                raise Exception("Nmap is not installed or not accessible. Please install nmap.")
            
            self.emit_progress(0, "Initializing scan parameters...")
            time.sleep(1)
            
            # Calculate expected work
            self.total_hosts = self.calculate_network_size(network)
            
            # Host discovery phase
            live_hosts = self.discover_hosts(network)
            
            if not live_hosts:
                raise Exception(f"No live hosts found in network {network}")
            
            # Port scanning phase
            results = []
            progress_per_host = 80 / len(live_hosts)  # 80% for port scanning
            
            for i, host in enumerate(live_hosts):
                self.emit_progress(
                    15 + (i * progress_per_host),
                    f"Scanning host {host} ({i+1}/{len(live_hosts)})"
                )
                
                host_data = self.scan_host_ports(host, scan_intensity)
                if host_data:
                    results.append(host_data)
                    self.scanned_hosts += 1
            
            # Vulnerability analysis phase
            self.emit_progress(95, "Analyzing vulnerabilities and calculating risk scores...")
            time.sleep(1)
            
            # Calculate summary statistics
            total_assets = len(results)
            critical_vulns = sum(
                len([cve for port in device.get('tcpPorts', []) 
                     for cve in port.get('cves', []) 
                     if cve['severity'] == 'CRITICAL'])
                for device in results
            )
            
            avg_risk_score = sum(device['riskScore'] for device in results) / len(results) if results else 0
            
            # Prepare final results
            scan_results = {
                'devices': results,
                'totalAssets': total_assets,
                'criticalVulns': critical_vulns,
                'riskScore': round(avg_risk_score, 1),
                'scanTimestamp': self.scan_start_time.strftime('%Y-%m-%d %H:%M:%S')
            }
            
            self.emit_progress(100, "Scan completed successfully")
            
            # Emit final results
            print(json.dumps({
                "type": "scan_complete",
                "payload": scan_results
            }), flush=True)
            
        except Exception as e:
            error_msg = str(e)
            print(json.dumps({
                "type": "scan_error",
                "payload": {"error": error_msg}
            }), flush=True)

def main():
    """Main entry point"""
    try:
        # Read configuration from stdin
        config_line = sys.stdin.readline().strip()
        if not config_line:
            raise Exception("No configuration provided")
        
        config = json.loads(config_line)
        
        # Create and run scanner
        scanner = NetworkScanner()
        scanner.run_scan(config)
        
    except KeyboardInterrupt:
        print(json.dumps({
            "type": "scan_error",
            "payload": {"error": "Scan interrupted by user"}
        }), flush=True)
    except Exception as e:
        print(json.dumps({
            "type": "scan_error",
            "payload": {"error": str(e)}
        }), flush=True)

if __name__ == "__main__":
    main()
