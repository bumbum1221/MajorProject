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
  versionDetection: boolean;
  osDetection: boolean;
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

  function startNetworkScan(config: ScanConfig) {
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
            startNetworkScan(config);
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
