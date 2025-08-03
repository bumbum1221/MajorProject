import type { Express } from "express";
import { createServer, type Server } from "http";
import { WebSocketServer, WebSocket } from "ws";
import { spawn, ChildProcess } from "child_process";
import { storage } from "./storage";
import path from "path";
import os from "os";

interface ScanConfig {
  networkRange: string;
  scanType: string;
  scanIntensity: string;
  continuousMonitoring: boolean;
  monitoringInterval: number;
  versionDetection: boolean;
  osDetection: boolean;
}

interface MonitoringSession {
  config: ScanConfig;
  intervalId: NodeJS.Timeout | null;
  lastScanResult: any;
  scanCount: number;
  alertCount: number;
  startTime: Date;
}

interface WebSocketMessage {
  type: string;
  payload?: any;
}

export async function registerRoutes(app: Express): Promise<Server> {
  const httpServer = createServer(app);
  
  // WebSocket server for real-time communication
  const wss = new WebSocketServer({ server: httpServer, path: '/ws' });
  
  let scanProcess: ChildProcess | null = null;
  let activeScanClients: Set<WebSocket> = new Set();
  let monitoringSession: MonitoringSession | null = null;

  // Auto-detect local network range
  function detectNetworkRange(): string {
    const interfaces = os.networkInterfaces();
    
    for (const [name, nets] of Object.entries(interfaces)) {
      if (!nets) continue;
      
      for (const net of nets) {
        // Skip internal and IPv6 addresses
        if (net.internal || net.family !== 'IPv4') continue;
        
        // Common private network ranges
        if (net.address.startsWith('192.168.')) {
          const parts = net.address.split('.');
          return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
        }
        if (net.address.startsWith('10.')) {
          const parts = net.address.split('.');
          return `${parts[0]}.0.0.0/8`;
        }
        if (net.address.startsWith('172.')) {
          const parts = net.address.split('.');
          const second = parseInt(parts[1]);
          if (second >= 16 && second <= 31) {
            return `${parts[0]}.${parts[1]}.0.0/16`;
          }
        }
      }
    }
    
    return '192.168.1.0/24'; // Default fallback
  }

  function broadcastToClients(message: WebSocketMessage) {
    activeScanClients.forEach((client) => {
      if (client.readyState === WebSocket.OPEN) {
        client.send(JSON.stringify(message));
      }
    });
  }

  function compareResults(previous: any, current: any): any {
    if (!previous) return null;
    
    const changes = {
      newDevices: [] as any[],
      removedDevices: [] as string[],
      changedDevices: [] as any[],
      newVulnerabilities: [] as any[]
    };
    
    const prevDevices = new Map(previous.devices?.map((d: any) => [d.host, d]) || []);
    const currentDevices = new Map(current.devices?.map((d: any) => [d.host, d]) || []);
    
    // Find new devices
    currentDevices.forEach((device: any, host: unknown) => {
      const hostKey = host as string;
      if (!prevDevices.has(hostKey)) {
        changes.newDevices.push(device);
      }
    });
    
    // Find removed devices
    prevDevices.forEach((device: any, host: unknown) => {
      const hostKey = host as string;
      if (!currentDevices.has(hostKey)) {
        changes.removedDevices.push(hostKey);
      }
    });
    
    // Find changed devices and new vulnerabilities
    currentDevices.forEach((currentDevice: any, host: unknown) => {
      const hostKey = host as string;
      const prevDevice = prevDevices.get(hostKey);
      if (prevDevice) {
        const deviceChanges: string[] = [];
        
        // Check for new ports
        const prevPorts = new Set((prevDevice as any)?.tcpPorts?.map((p: any) => p.port) || []);
        const currentPorts = (currentDevice as any)?.tcpPorts || [];
        
        for (const port of currentPorts) {
          if (!prevPorts.has(port.port)) {
            deviceChanges.push(`New port opened: ${port.port} (${port.name})`);
          }
          
          // Check for new vulnerabilities on this port
          for (const vuln of port.cves || []) {
            const prevPortData = (prevDevice as any)?.tcpPorts?.find((p: any) => p.port === port.port);
            const hadVuln = prevPortData?.cves?.some((v: any) => v.id === vuln.id);
            
            if (!hadVuln) {
              changes.newVulnerabilities.push({
                host: hostKey,
                port: port.port,
                vulnerability: vuln
              });
              deviceChanges.push(`New ${vuln.severity} vulnerability: ${vuln.id}`);
            }
          }
        }
        
        if (deviceChanges.length > 0) {
          changes.changedDevices.push({ host: hostKey, changes: deviceChanges });
        }
      }
    });
    
    return changes;
  }

  function generateAlert(changes: any) {
    const alerts: string[] = [];
    
    if (changes.newDevices.length > 0) {
      alerts.push(`🔍 ${changes.newDevices.length} new device(s) detected`);
    }
    
    if (changes.removedDevices.length > 0) {
      alerts.push(`📤 ${changes.removedDevices.length} device(s) went offline`);
    }
    
    if (changes.newVulnerabilities.length > 0) {
      const critical = changes.newVulnerabilities.filter((v: any) => v.vulnerability.severity === 'CRITICAL').length;
      const high = changes.newVulnerabilities.filter((v: any) => v.vulnerability.severity === 'HIGH').length;
      
      if (critical > 0) {
        alerts.push(`🚨 ${critical} CRITICAL vulnerabilities discovered`);
      }
      if (high > 0) {
        alerts.push(`⚠️ ${high} HIGH severity vulnerabilities found`);
      }
    }
    
    return alerts;
  }

  function startContinuousMonitoring(config: ScanConfig) {
    console.log(`Starting continuous monitoring with ${config.monitoringInterval} minute intervals`);
    
    monitoringSession = {
      config,
      intervalId: null,
      lastScanResult: null,
      scanCount: 0,
      alertCount: 0,
      startTime: new Date()
    };

    // Schedule periodic scans
    monitoringSession.intervalId = setInterval(() => {
      console.log('Running scheduled monitoring scan...');
      broadcastToClients({
        type: 'monitoring_scan',
        payload: {
          message: 'Running scheduled monitoring scan...',
          scanNumber: monitoringSession!.scanCount + 1
        }
      });
      startNetworkScan(config, true);
    }, config.monitoringInterval * 60 * 1000); // Convert minutes to milliseconds

    // Broadcast monitoring status
    broadcastToClients({
      type: 'monitoring_started',
      payload: {
        intervalMinutes: config.monitoringInterval,
        nextScanTime: new Date(Date.now() + config.monitoringInterval * 60 * 1000).toISOString()
      }
    });
  }

  function stopContinuousMonitoring(reason = 'Manually stopped') {
    if (monitoringSession && monitoringSession.intervalId) {
      clearInterval(monitoringSession.intervalId);
      
      const session = monitoringSession;
      monitoringSession = null;
      
      broadcastToClients({
        type: 'monitoring_stopped',
        payload: {
          reason,
          totalScans: session.scanCount,
          alertsGenerated: session.alertCount,
          duration: Date.now() - session.startTime.getTime()
        }
      });
      
      console.log(`Continuous monitoring stopped: ${reason}`);
      return true;
    }
    return false;
  }

  function startNetworkScan(config: ScanConfig, isMonitoringScan = false) {
    if (scanProcess) {
      console.log('Scan already in progress, terminating previous scan');
      scanProcess.kill();
    }

    console.log('Starting network scan with config:', config);
    
    // Path to Python scanner
    const pythonScriptPath = path.join(process.cwd(), 'server', 'scanner_backend.py');
    
    // Spawn Python process
    scanProcess = spawn('python3', [pythonScriptPath], {
      stdio: ['pipe', 'pipe', 'pipe']
    });

    if (scanProcess.stdin) {
      // Send configuration to Python script
      scanProcess.stdin.write(JSON.stringify(config) + '\n');
      scanProcess.stdin.end();
    }

    scanProcess.stdout?.on('data', (data) => {
      try {
        const lines = data.toString().split('\n').filter((line: string) => line.trim());
        lines.forEach((line: string) => {
          try {
            const message = JSON.parse(line);
            
            // Handle scan completion for monitoring
            if (message.type === 'scan_complete' && isMonitoringScan && monitoringSession) {
              const scanResult = message.payload;
              const changes = compareResults(monitoringSession.lastScanResult, scanResult);
              
              if (changes && (changes.newDevices.length > 0 || changes.removedDevices.length > 0 || changes.newVulnerabilities.length > 0)) {
                const alerts = generateAlert(changes);
                monitoringSession.alertCount += alerts.length;
                
                // Add changes to scan result
                scanResult.changes = changes;
                
                // Broadcast alerts
                broadcastToClients({
                  type: 'monitoring_alert',
                  payload: {
                    alerts,
                    changes,
                    timestamp: new Date().toISOString()
                  }
                });
              }
              
              monitoringSession.lastScanResult = scanResult;
              monitoringSession.scanCount++;
            }
            
            broadcastToClients(message);
          } catch (e) {
            console.log('Scanner output:', line);
          }
        });
      } catch (error) {
        console.error('Error parsing scanner output:', error);
      }
    });

    scanProcess.stderr?.on('data', (data) => {
      console.error('Scanner error:', data.toString());
      broadcastToClients({
        type: 'scan_error',
        payload: { error: data.toString() }
      });
    });

    scanProcess.on('close', (code) => {
      console.log(`Scanner process exited with code ${code}`);
      scanProcess = null;
      
      if (code !== 0) {
        broadcastToClients({
          type: 'scan_error',
          payload: { error: `Scanner process exited with code ${code}` }
        });
      }
    });

    scanProcess.on('error', (error) => {
      console.error('Failed to start scanner process:', error);
      broadcastToClients({
        type: 'scan_error',
        payload: { error: `Failed to start scanner: ${error.message}` }
      });
    });
  }

  wss.on('connection', (ws) => {
    console.log('WebSocket client connected');
    activeScanClients.add(ws);

    ws.on('message', (data) => {
      try {
        const message: WebSocketMessage = JSON.parse(data.toString());
        
        switch (message.type) {
          case 'start_scan':
            const config = message.payload as ScanConfig;
            if (!config.networkRange) {
              ws.send(JSON.stringify({
                type: 'scan_error',
                payload: { error: 'Network range is required' }
              }));
              return;
            }
            // Stop any existing monitoring session
            if (monitoringSession && monitoringSession.intervalId) {
              clearInterval(monitoringSession.intervalId);
              monitoringSession = null;
              broadcastToClients({
                type: 'monitoring_stopped',
                payload: { reason: 'New scan started' }
              });
            }
            
            startNetworkScan(config);
            
            // Start continuous monitoring if enabled
            if (config.continuousMonitoring) {
              startContinuousMonitoring(config);
            }
            break;
            
          case 'stop_scan':
            if (scanProcess) {
              scanProcess.kill();
              scanProcess = null;
              broadcastToClients({
                type: 'scan_progress',
                payload: {
                  percent: 0,
                  status: 'Scan stopped by user',
                  hostsScanned: 0,
                  hostsAlive: 0,
                  portsFound: 0,
                  vulnsFound: 0
                }
              });
            }
            break;

          case 'stop_monitoring':
            stopContinuousMonitoring('Stopped by user');
            break;

          case 'get_monitoring_status':
            if (monitoringSession) {
              const nextScanTime = monitoringSession.intervalId ? 
                new Date(Date.now() + monitoringSession.config.monitoringInterval * 60 * 1000).toISOString() : 
                undefined;
              
              ws.send(JSON.stringify({
                type: 'monitoring_status',
                payload: {
                  isActive: !!monitoringSession.intervalId,
                  intervalMinutes: monitoringSession.config.monitoringInterval,
                  nextScanTime,
                  lastScanTime: monitoringSession.lastScanResult?.scanTimestamp,
                  totalScans: monitoringSession.scanCount,
                  alertsGenerated: monitoringSession.alertCount
                }
              }));
            } else {
              ws.send(JSON.stringify({
                type: 'monitoring_status',
                payload: {
                  isActive: false
                }
              }));
            }
            break;
            
          case 'detect_network':
            const detectedNetwork = detectNetworkRange();
            ws.send(JSON.stringify({
              type: 'network_detected',
              payload: { network: detectedNetwork }
            }));
            break;
            
          default:
            console.log('Unknown message type:', message.type);
        }
      } catch (error) {
        console.error('Error handling WebSocket message:', error);
        ws.send(JSON.stringify({
          type: 'error',
          payload: { error: 'Invalid message format' }
        }));
      }
    });

    ws.on('close', () => {
      console.log('WebSocket client disconnected');
      activeScanClients.delete(ws);
    });

    ws.on('error', (error) => {
      console.error('WebSocket error:', error);
      activeScanClients.delete(ws);
    });
  });

  // Cleanup on server shutdown
  process.on('SIGTERM', () => {
    if (scanProcess) {
      scanProcess.kill();
    }
  });

  process.on('SIGINT', () => {
    if (scanProcess) {
      scanProcess.kill();
    }
  });

  return httpServer;
}
