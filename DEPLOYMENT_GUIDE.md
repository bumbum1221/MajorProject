# Network Vulnerability Scanner - Local Deployment Guide

## Overview
This guide will help you deploy and run the NetSecure Pro vulnerability scanner on your local machine to scan your home or office network.

## Prerequisites

### Required Software
1. **Node.js** (version 18 or higher)
   - Download from: https://nodejs.org/
   - Verify installation: `node --version`

2. **Python 3** (version 3.8 or higher)
   - Download from: https://python.org/
   - Verify installation: `python3 --version`

3. **Nmap** (Network Mapper)
   - **Windows**: Download from https://nmap.org/download.html
   - **macOS**: `brew install nmap` or download from nmap.org
   - **Linux**: `sudo apt-get install nmap` (Ubuntu/Debian) or `sudo yum install nmap` (CentOS/RHEL)
   - Verify installation: `nmap --version`

## Installation Steps

### 1. Download the Project
```bash
# Clone or download the project files to your local machine
cd /path/to/your/project
```

### 2. Install Node.js Dependencies
```bash
npm install
```

### 3. Install Python Dependencies
```bash
pip install python-nmap requests
```

### 4. Verify Dependencies
```bash
# Test nmap installation
nmap --version

# Test Python libraries
python3 -c "import nmap, requests; print('Python dependencies OK')"
```

## Running the Application

### 1. Start the Application
```bash
npm run dev
```

This will start:
- Frontend dashboard on http://localhost:5000
- Backend WebSocket server
- Python scanner integration

### 2. Access the Dashboard
Open your web browser and navigate to:
```
http://localhost:5000
```

You should see the NetSecure Pro dashboard with a dark cybersecurity theme.

## Using the Scanner

### 1. Network Detection
- Click the "Detect" button next to "Auto-detect network"
- The application will automatically detect your local network range (e.g., 192.168.1.0/24)

### 2. Configure Scan Parameters
- **Network Range**: Your local network (e.g., 192.168.1.0/24 for home networks)
- **Scan Type**: 
  - "Unauthenticated" - Surface scan without credentials
  - "Authenticated" - Deep scan with credentials (not implemented yet)
- **Scan Intensity**:
  - "Stealth" - Slow, less detectable
  - "Normal" - Balanced speed and stealth
  - "Aggressive" - Fast, more comprehensive
  - "Insane" - Fastest, most detectable

### 3. Execute Scan
1. Click "Execute Scan" button
2. Watch real-time progress updates
3. View discovered devices, open ports, and vulnerabilities
4. Export results as CSV or PDF

## Network Examples

### Home Network
```
Network Range: 192.168.1.0/24
Scan Type: Unauthenticated
Intensity: Normal
```

### Office Network
```
Network Range: 10.0.0.0/24
Scan Type: Unauthenticated  
Intensity: Stealth (to avoid detection)
```

### Single Device
```
Network Range: 192.168.1.100
Scan Type: Unauthenticated
Intensity: Aggressive
```

## Understanding Results

### Dashboard Metrics
- **Network Assets**: Total devices found
- **Critical Vulnerabilities**: High-risk security issues
- **Risk Score**: Overall network security rating (0-100)
- **Last Scan**: Timestamp of most recent scan

### Device Information
- **IP Address**: Device network address
- **MAC Address**: Hardware identifier
- **OS Detection**: Operating system (when detectable)
- **Open Ports**: Available network services
- **Vulnerabilities**: Known security issues (CVEs)

### Vulnerability Levels
- **Critical**: Immediate action required
- **High**: Address soon
- **Medium**: Monitor and plan fixes
- **Low**: Best practice improvements

## Permissions and Limitations

### Running Without Root/Admin
The scanner is configured to work without administrator privileges by using:
- TCP connect scans instead of SYN scans
- Standard port scanning techniques
- No OS fingerprinting (requires root)

### Network Discovery Range
- Scans only local network ranges (192.168.x.x, 10.x.x.x, 172.16-31.x.x)
- Does not scan external/internet addresses
- Respects network boundaries and firewalls

## Troubleshooting

### Common Issues

1. **"WebSocket Disconnected"**
   - Ensure the application is running: `npm run dev`
   - Check no other service is using port 5000

2. **"Nmap not found"**
   - Install nmap using your system's package manager
   - Add nmap to your system PATH

3. **"No hosts found"**
   - Verify network range is correct
   - Check if firewall is blocking ping/scanning
   - Try scanning single IP: 192.168.1.1

4. **Permission errors**
   - The scanner is designed to work without admin rights
   - If you see "requires root", the scan type needs adjustment

### Performance Tips
- Start with small network ranges (e.g., 192.168.1.1-10)
- Use "Normal" intensity for balanced performance
- Larger networks take longer (up to 30+ minutes for /24 networks)

## Security and Ethics

### Legal Usage
- Only scan networks you own or have explicit permission to test
- Respect network policies and terms of service
- Use responsibly in corporate environments

### Best Practices
- Run scans during maintenance windows
- Use "Stealth" mode in production environments
- Document and track scan results for security audits
- Follow responsible disclosure for discovered vulnerabilities

## Support

If you encounter issues:
1. Check the browser console for error messages
2. Verify all dependencies are installed correctly
3. Test with a single IP address first
4. Ensure network connectivity to target devices

## Export and Reporting

### CSV Export
- Contains detailed device and vulnerability information
- Compatible with Excel and security tools
- Includes remediation recommendations

### PDF Reports
- Executive summary format
- Suitable for management reporting
- Includes risk assessment and recommendations

The scanner provides industry-grade vulnerability assessment capabilities for your local network security monitoring needs.