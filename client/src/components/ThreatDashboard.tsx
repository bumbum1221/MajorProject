import { useState, useEffect, useCallback } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Checkbox } from "@/components/ui/checkbox";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Badge } from "@/components/ui/badge";
import { useToast } from "@/hooks/use-toast";
import { 
  Shield, 
  Network, 
  TriangleAlert, 
  TrendingUp, 
  Clock,
  Play,
  Pause,
  Download,
  Settings,
  Search,
  Wand2,
  Check,
  LoaderPinwheel,
  Info,
  FileText,
  Activity
} from "lucide-react";
import type { ScanConfig, ScanProgress, Device, ScanResult } from "@shared/schema";

export default function ThreatDashboard() {
  const { toast } = useToast();
  const [socket, setSocket] = useState<WebSocket | null>(null);
  const [connectionStatus, setConnectionStatus] = useState<'disconnected' | 'connecting' | 'connected'>('disconnected');
  const [currentTime, setCurrentTime] = useState(new Date().toLocaleTimeString());
  
  // Scan configuration state
  const [scanConfig, setScanConfig] = useState<ScanConfig>({
    networkRange: "192.168.1.0/24",
    scanType: "unauthenticated",
    scanIntensity: "normal",
    continuousMonitoring: false,
    monitoringInterval: 60,
    versionDetection: true,
    osDetection: true,
  });
  
  // Scan state
  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState<ScanProgress>({
    percent: 0,
    status: "Ready",
    hostsScanned: 0,
    hostsAlive: 0,
    portsFound: 0,
    vulnsFound: 0,
  });
  
  // Results state
  const [scanResults, setScanResults] = useState<ScanResult | null>(null);
  const [showResults, setShowResults] = useState(false);
  const [autoDetecting, setAutoDetecting] = useState(false);
  
  // Monitoring state
  const [monitoringActive, setMonitoringActive] = useState(false);
  const [monitoringStats, setMonitoringStats] = useState({
    nextScanTime: null as string | null,
    totalScans: 0,
    alertsGenerated: 0,
    lastScanTime: null as string | null,
  });
  const [monitoringAlerts, setMonitoringAlerts] = useState<any[]>([]);

  // Update clock every second
  useEffect(() => {
    const interval = setInterval(() => {
      setCurrentTime(new Date().toLocaleTimeString());
    }, 1000);
    return () => clearInterval(interval);
  }, []);

  // WebSocket connection
  useEffect(() => {
    const connectWebSocket = () => {
      try {
        setConnectionStatus('connecting');
        const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
        const wsUrl = `${protocol}//${window.location.host}/ws`;
        const ws = new WebSocket(wsUrl);

        ws.onopen = () => {
          console.log('WebSocket connected');
          setConnectionStatus('connected');
          setSocket(ws);
        };

        ws.onclose = () => {
          console.log('WebSocket disconnected');
          setConnectionStatus('disconnected');
          setSocket(null);
          // Attempt to reconnect after 3 seconds
          setTimeout(connectWebSocket, 3000);
        };

        ws.onerror = (error) => {
          console.error('WebSocket error:', error);
          setConnectionStatus('disconnected');
        };

        ws.onmessage = (event) => {
          try {
            const data = JSON.parse(event.data);
            handleWebSocketMessage(data);
          } catch (error) {
            console.error('Error parsing WebSocket message:', error);
          }
        };

      } catch (error) {
        console.error('Failed to connect WebSocket:', error);
        setConnectionStatus('disconnected');
      }
    };

    connectWebSocket();

    return () => {
      if (socket) {
        socket.close();
      }
    };
  }, []);

  const handleWebSocketMessage = useCallback((data: any) => {
    switch (data.type) {
      case 'scan_progress':
        setScanProgress(data.payload);
        break;
      case 'scan_complete':
        setIsScanning(false);
        setScanResults(data.payload);
        setShowResults(true);
        toast({
          title: "Scan Complete",
          description: "Network vulnerability scan completed successfully.",
        });
        break;
      case 'scan_error':
        setIsScanning(false);
        toast({
          title: "Scan Error",
          description: data.payload.error,
          variant: "destructive",
        });
        break;
      case 'network_detected':
        setScanConfig(prev => ({ ...prev, networkRange: data.payload.network }));
        setAutoDetecting(false);
        toast({
          title: "Network Detected",
          description: `Found network: ${data.payload.network}`,
        });
        break;
      case 'monitoring_started':
        setMonitoringActive(true);
        setMonitoringStats(prev => ({
          ...prev,
          nextScanTime: data.payload.nextScanTime,
        }));
        toast({
          title: "Continuous Monitoring Started",
          description: `Scanning every ${data.payload.intervalMinutes} minutes`,
        });
        break;
      case 'monitoring_stopped':
        setMonitoringActive(false);
        setMonitoringStats(prev => ({
          ...prev,
          nextScanTime: null,
          totalScans: data.payload.totalScans || prev.totalScans,
          alertsGenerated: data.payload.alertsGenerated || prev.alertsGenerated,
        }));
        toast({
          title: "Monitoring Stopped",
          description: data.payload.reason,
        });
        break;
      case 'monitoring_scan':
        toast({
          title: "Scheduled Scan",
          description: `Scan #${data.payload.scanNumber} running`,
        });
        break;
      case 'monitoring_alert':
        const alerts = data.payload.alerts;
        setMonitoringAlerts(prev => [...prev, data.payload]);
        setMonitoringStats(prev => ({
          ...prev,
          alertsGenerated: prev.alertsGenerated + alerts.length
        }));
        
        alerts.forEach((alert: string) => {
          toast({
            title: "Security Alert",
            description: alert,
            variant: alert.includes('CRITICAL') ? "destructive" : "default",
          });
        });
        break;
      case 'monitoring_status':
        setMonitoringActive(data.payload.isActive);
        setMonitoringStats({
          nextScanTime: data.payload.nextScanTime || null,
          totalScans: data.payload.totalScans || 0,
          alertsGenerated: data.payload.alertsGenerated || 0,
          lastScanTime: data.payload.lastScanTime || null,
        });
        break;
    }
  }, [toast]);

  const handleStartScan = () => {
    if (!socket || socket.readyState !== WebSocket.OPEN) {
      toast({
        title: "Connection Error",
        description: "WebSocket is not connected. Please wait for connection.",
        variant: "destructive",
      });
      return;
    }

    if (!scanConfig.networkRange) {
      toast({
        title: "Configuration Error",
        description: "Please specify a network range to scan.",
        variant: "destructive",
      });
      return;
    }

    setIsScanning(true);
    setShowResults(false);
    setScanProgress({
      percent: 0,
      status: "Initializing scan...",
      hostsScanned: 0,
      hostsAlive: 0,
      portsFound: 0,
      vulnsFound: 0,
    });

    socket.send(JSON.stringify({
      type: 'start_scan',
      payload: scanConfig
    }));
  };

  const handleStopScan = () => {
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ type: 'stop_scan' }));
    }
    setIsScanning(false);
  };

  const handleStopMonitoring = () => {
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ type: 'stop_monitoring' }));
    }
  };

  // Request monitoring status on connection
  useEffect(() => {
    if (socket && socket.readyState === WebSocket.OPEN) {
      socket.send(JSON.stringify({ type: 'get_monitoring_status' }));
    }
  }, [socket]);

  const handleAutoDetect = () => {
    if (!socket || socket.readyState !== WebSocket.OPEN) {
      toast({
        title: "Connection Error",
        description: "WebSocket is not connected.",
        variant: "destructive",
      });
      return;
    }

    setAutoDetecting(true);
    socket.send(JSON.stringify({ type: 'detect_network' }));
  };

  const getConnectionStatusColor = () => {
    switch (connectionStatus) {
      case 'connected': return 'text-green-400';
      case 'connecting': return 'text-yellow-400';
      default: return 'text-red-400';
    }
  };

  const getConnectionStatusText = () => {
    switch (connectionStatus) {
      case 'connected': return 'Connected';
      case 'connecting': return 'Connecting...';
      default: return 'Disconnected';
    }
  };

  const getSeverityColor = (severity: string) => {
    switch (severity.toUpperCase()) {
      case 'CRITICAL': return 'bg-red-500';
      case 'HIGH': return 'bg-orange-500';
      case 'MEDIUM': return 'bg-yellow-500';
      case 'LOW': return 'bg-green-500';
      default: return 'bg-gray-500';
    }
  };

  const exportCSV = () => {
    if (!scanResults) return;

    let csv = 'IP Address,MAC Address,OS,Port,Service,Version,CVE ID,CVSS Score,Severity,Description,Remediation\n';
    
    scanResults.devices.forEach(device => {
      if (!device.tcpPorts || device.tcpPorts.length === 0) {
        csv += `${device.host},${device.mac},${device.osMatches.length > 0 ? device.osMatches[0].name : 'Unknown'},,,,,,,,\n`;
      } else {
        device.tcpPorts.forEach(port => {
          if (!port.cves || port.cves.length === 0) {
            csv += `${device.host},${device.mac},${device.osMatches.length > 0 ? device.osMatches[0].name : 'Unknown'},${port.port},${port.product},${port.version},,,,,,\n`;
          } else {
            port.cves.forEach(cve => {
              csv += `${device.host},${device.mac},${device.osMatches.length > 0 ? device.osMatches[0].name : 'Unknown'},${port.port},${port.product},${port.version},${cve.id},${cve.score},${cve.severity},"${cve.description.replace(/"/g, '""')}","${cve.remediation.replace(/"/g, '""')}"\n`;
            });
          }
        });
      }
    });

    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement("a");
    const url = URL.createObjectURL(blob);
    link.setAttribute("href", url);
    link.setAttribute("download", `threat-report-${new Date().toISOString().split('T')[0]}.csv`);
    link.style.visibility = 'hidden';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className="min-h-screen">
      {/* Header */}
      <header className="bg-black/90 backdrop-blur-sm border-b border-green-500/30 sticky top-0 z-50 relative overflow-hidden">
        <div className="absolute inset-0 bg-gradient-to-r from-green-500/5 via-transparent to-purple-500/5"></div>
        <div className="scanning-line absolute bottom-0 left-0 w-full h-px"></div>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 relative">
          <div className="flex items-center justify-between h-20">
            <div className="flex items-center space-x-4">
              <div className="flex items-center space-x-4">
                <Shield className="cyber-text text-3xl animate-pulse" />
                <div>
                  <h1 className="text-2xl font-bold terminal-header glitch cyber-text" data-text="VULNDETECT PRO">
                    VULNDETECT PRO
                  </h1>
                  <span className="text-xs cyber-accent font-mono tracking-wider">
                    [NEURAL SECURITY MATRIX v4.0]
                  </span>
                </div>
              </div>
            </div>
            <div className="flex items-center space-x-6">
              <div className="flex items-center space-x-3 bg-black/50 border border-green-500/30 rounded px-4 py-2">
                <div className={`w-3 h-3 rounded-full ${
                  connectionStatus === 'connected' ? 'status-online' : 
                  connectionStatus === 'connecting' ? 'status-scanning' : 'status-offline'
                }`}></div>
                <span className={`text-sm font-mono tracking-wider ${
                  connectionStatus === 'connected' ? 'cyber-text' : 
                  connectionStatus === 'connecting' ? 'cyber-info' : 'cyber-danger'
                }`}>
                  {connectionStatus === 'connected' ? 'ONLINE' : 
                   connectionStatus === 'connecting' ? 'SYNCING' : 'OFFLINE'}
                </span>
              </div>
              <div className="flex items-center space-x-2 bg-black/50 border border-green-500/30 rounded px-4 py-2">
                <Clock className="w-4 h-4 cyber-text" />
                <span className="text-sm font-mono cyber-text tracking-wider">
                  [{currentTime}]
                </span>
              </div>
              <Button variant="ghost" size="sm" className="cyber-button">
                <Settings className="w-4 h-4" />
              </Button>
            </div>
          </div>
        </div>
      </header>

      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        
        {/* Dashboard Overview */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
          <Card className="card-glow">
            <CardContent className="p-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs font-mono tracking-wider cyber-accent uppercase">[NETWORK_ASSETS]</p>
                  <p className="text-4xl font-bold cyber-text mt-2 font-mono">{scanResults?.totalAssets || 0}</p>
                  <p className="cyber-text text-sm mt-2 font-mono">
                    <TrendingUp className="w-4 h-4 inline mr-1" />
                    {scanResults ? 'SCAN_COMPLETE' : 'READY_TO_SCAN'}
                  </p>
                </div>
                <div className="bg-green-500/10 p-4 rounded border border-green-500/30">
                  <Network className="cyber-info text-2xl" />
                </div>
              </div>
            </CardContent>
          </Card>

          <Card className="card-glow">
            <CardContent className="p-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs font-mono tracking-wider cyber-accent uppercase">[CRITICAL_VULNS]</p>
                  <p className="text-4xl font-bold cyber-danger mt-2 font-mono">{scanResults?.criticalVulns || 0}</p>
                  <p className="cyber-warning text-sm mt-2 font-mono">
                    <TriangleAlert className="w-4 h-4 inline mr-1" />
                    {(scanResults?.criticalVulns || 0) > 0 ? 'ACTION_REQUIRED' : 'SECURE_STATUS'}
                  </p>
                </div>
                <div className="bg-red-500/10 p-4 rounded border border-red-500/30">
                  <TriangleAlert className="cyber-danger text-2xl animate-pulse" />
                </div>
              </div>
            </CardContent>
          </Card>

          <Card className="card-glow">
            <CardContent className="p-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs font-mono tracking-wider cyber-accent uppercase">[RISK_SCORE]</p>
                  <p className="text-4xl font-bold cyber-warning mt-2 font-mono">{scanResults?.riskScore || 0}</p>
                  <p className="text-sm mt-2 font-mono">
                    <span className="cyber-warning">{(scanResults?.riskScore || 0) > 70 ? 'HIGH_RISK' : (scanResults?.riskScore || 0) > 40 ? 'MED_RISK' : 'LOW_RISK'}</span>
                    <span className="cyber-accent"> ENVIRONMENT</span>
                  </p>
                </div>
                <div className="bg-yellow-500/10 p-4 rounded border border-yellow-500/30">
                  <TrendingUp className="cyber-warning text-2xl" />
                </div>
              </div>
            </CardContent>
          </Card>

          <Card className="card-glow">
            <CardContent className="p-6">
              <div className="flex items-center justify-between">
                <div>
                  <p className="text-xs font-mono tracking-wider cyber-accent uppercase">[LAST_SCAN]</p>
                  <p className="text-lg font-bold cyber-text mt-2 font-mono">{scanResults?.scanTimestamp || 'NEVER'}</p>
                  <p className="cyber-text text-sm mt-2 font-mono">
                    <Check className="w-4 h-4 inline mr-1" />
                    {scanResults ? 'COMPLETED' : 'STANDBY'}
                  </p>
                </div>
                <div className="bg-green-500/10 p-4 rounded border border-green-500/30">
                  <Clock className="cyber-text text-2xl" />
                </div>
              </div>
            </CardContent>
          </Card>
        </div>

        {/* Scan Configuration */}
        <Card className="card-glow mb-8">
          <CardHeader>
            <div className="flex items-center justify-between">
              <div>
                <CardTitle className="text-xl font-bold terminal-header cyber-text">[SCAN_CONFIGURATION]</CardTitle>
                <p className="cyber-accent text-sm mt-1 font-mono tracking-wide">
                  CONFIGURE NETWORK VULNERABILITY ASSESSMENT PARAMETERS
                </p>
              </div>
              <div className="flex items-center space-x-3">
                <span className="text-sm cyber-accent font-mono">AUTO_DETECT:</span>
                <Button 
                  variant="outline" 
                  size="sm" 
                  onClick={handleAutoDetect}
                  disabled={autoDetecting || connectionStatus !== 'connected'}
                  className="cyber-button"
                >
                  {autoDetecting ? <LoaderPinwheel className="w-4 h-4 mr-1 animate-spin" /> : <Wand2 className="w-4 h-4 mr-1" />}
                  {autoDetecting ? 'SCANNING...' : 'DETECT'}
                </Button>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
              <div>
                <Label className="cyber-accent mb-2 flex items-center font-mono text-sm tracking-wider">
                  <Network className="w-4 h-4 mr-2" />
                  [TARGET_NETWORK_RANGE]
                </Label>
                <Input
                  type="text"
                  value={scanConfig.networkRange}
                  onChange={(e) => setScanConfig(prev => ({ ...prev, networkRange: e.target.value }))}
                  placeholder="192.168.1.0/24"
                  className="cyber-input font-mono"
                />
                <p className="text-xs cyber-accent mt-1 font-mono">SUPPORTS CIDR NOTATION AND IP RANGES</p>
              </div>

              <div>
                <Label className="cyber-accent mb-2 flex items-center font-mono text-sm tracking-wider">
                  <Shield className="w-4 h-4 mr-2" />
                  [SCAN_AUTHENTICATION]
                </Label>
                <Select value={scanConfig.scanType} onValueChange={(value: any) => setScanConfig(prev => ({ ...prev, scanType: value }))}>
                  <SelectTrigger className="cyber-input font-mono">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="bg-black border-green-500/30">
                    <SelectItem value="unauthenticated" className="cyber-text font-mono">UNAUTHENTICATED (SAFE)</SelectItem>
                    <SelectItem value="authenticated" className="cyber-text font-mono">AUTHENTICATED (DEEP_SCAN)</SelectItem>
                    <SelectItem value="passive" className="cyber-text font-mono">PASSIVE_MONITORING</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div>
                <Label className="cyber-accent mb-2 flex items-center font-mono text-sm tracking-wider">
                  <Activity className="w-4 h-4 mr-2" />
                  [SCAN_INTENSITY]
                </Label>
                <Select value={scanConfig.scanIntensity} onValueChange={(value: any) => setScanConfig(prev => ({ ...prev, scanIntensity: value }))}>
                  <SelectTrigger className="cyber-input font-mono">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="bg-black border-green-500/30">
                    <SelectItem value="stealth" className="cyber-text font-mono">STEALTH (T2 - IDS_EVASION)</SelectItem>
                    <SelectItem value="normal" className="cyber-text font-mono">NORMAL (T3 - BALANCED)</SelectItem>
                    <SelectItem value="aggressive" className="cyber-text font-mono">AGGRESSIVE (T4 - FAST)</SelectItem>
                    <SelectItem value="insane" className="cyber-text font-mono">INSANE (T5 - FASTEST)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="flex flex-col lg:flex-row justify-between items-start lg:items-center space-y-4 lg:space-y-0">
              <div className="flex flex-wrap items-center gap-4">
                <div className="space-y-3">
                  <div className="flex items-center space-x-3">
                    <Checkbox 
                      id="continuous-monitoring" 
                      checked={scanConfig.continuousMonitoring}
                      onCheckedChange={(checked) => setScanConfig(prev => ({ ...prev, continuousMonitoring: !!checked }))}
                      className="border-green-500/50 data-[state=checked]:bg-green-500/20"
                    />
                    <Label htmlFor="continuous-monitoring" className="text-sm cyber-accent font-mono tracking-wider">
                      [ENABLE_CONTINUOUS_MONITORING]
                    </Label>
                  </div>
                  
                  {scanConfig.continuousMonitoring && (
                    <div className="ml-6 space-y-2">
                      <Label className="text-xs cyber-accent font-mono">
                        MONITORING_INTERVAL: {scanConfig.monitoringInterval} MINUTES
                      </Label>
                      <input
                        type="range"
                        min="5"
                        max="240"
                        step="5"
                        value={scanConfig.monitoringInterval}
                        onChange={(e) => setScanConfig(prev => ({ ...prev, monitoringInterval: parseInt(e.target.value) }))}
                        className="w-full h-2 bg-black/50 border border-green-500/30 rounded-lg appearance-none cursor-pointer slider"
                        style={{
                          background: `linear-gradient(to right, var(--cyber-green) 0%, var(--cyber-green) ${((scanConfig.monitoringInterval - 5) / (240 - 5)) * 100}%, rgba(0,255,65,0.1) ${((scanConfig.monitoringInterval - 5) / (240 - 5)) * 100}%, rgba(0,255,65,0.1) 100%)`
                        }}
                      />
                      <div className="flex justify-between text-xs cyber-accent font-mono">
                        <span>5_MIN</span>
                        <span>1_HOUR</span>
                        <span>4_HOURS</span>
                      </div>
                    </div>
                  )}
                </div>
                <div className="flex items-center space-x-3">
                  <Checkbox 
                    id="version-detection" 
                    checked={scanConfig.versionDetection}
                    onCheckedChange={(checked) => setScanConfig(prev => ({ ...prev, versionDetection: !!checked }))}
                    className="border-green-500/50 data-[state=checked]:bg-green-500/20"
                  />
                  <Label htmlFor="version-detection" className="text-sm cyber-accent font-mono tracking-wider">
                    [SERVICE_VERSION_DETECTION]
                  </Label>
                </div>
                <div className="flex items-center space-x-3">
                  <Checkbox 
                    id="os-detection" 
                    checked={scanConfig.osDetection}
                    onCheckedChange={(checked) => setScanConfig(prev => ({ ...prev, osDetection: !!checked }))}
                    className="border-green-500/50 data-[state=checked]:bg-green-500/20"
                  />
                  <Label htmlFor="os-detection" className="text-sm cyber-accent font-mono tracking-wider">
                    [OS_FINGERPRINTING]
                  </Label>
                </div>
              </div>
              
              <div className="flex space-x-3">
                <Button variant="outline" className="cyber-button font-mono tracking-wider">
                  <FileText className="w-4 h-4 mr-2" />
                  SAVE_CONFIG
                </Button>
                {isScanning ? (
                  <Button onClick={handleStopScan} className="border-red-500/50 cyber-danger hover:bg-red-500/20 font-mono tracking-wider">
                    <Pause className="w-4 h-4 mr-2" />
                    ABORT_SCAN
                  </Button>
                ) : (
                  <Button 
                    onClick={handleStartScan} 
                    disabled={connectionStatus !== 'connected'}
                    className="cyber-button px-8 py-3 font-bold font-mono tracking-wider"
                  >
                    <Play className="w-4 h-4 mr-2" />
                    INITIATE_SCAN
                  </Button>
                )}
                {monitoringActive && (
                  <Button 
                    onClick={handleStopMonitoring}
                    variant="outline"
                    className="border-red-500/50 cyber-danger hover:bg-red-500/20 font-mono tracking-wider"
                  >
                    <Pause className="w-4 h-4 mr-2" />
                    TERMINATE_MONITORING
                  </Button>
                )}
              </div>
            </div>
          </CardContent>
        </Card>

        {/* Active Monitoring Status */}
        {monitoringActive && (
          <Card className="card-glow bg-gradient-to-r from-orange-900/20 to-red-900/20 border-orange-500/30 mb-8">
            <CardHeader>
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-2">
                  <div className="w-3 h-3 bg-orange-400 rounded-full animate-pulse"></div>
                  <CardTitle className="text-lg font-semibold text-orange-300">Continuous Monitoring Active</CardTitle>
                </div>
                <Button 
                  onClick={handleStopMonitoring}
                  variant="outline"
                  size="sm"
                  className="border-orange-500/50 text-orange-400 hover:bg-orange-500/20"
                >
                  <Pause className="w-4 h-4 mr-1" />
                  Stop
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="text-center">
                  <p className="text-2xl font-bold text-orange-400">{scanConfig.monitoringInterval}m</p>
                  <p className="text-xs text-gray-400">Scan Interval</p>
                </div>
                <div className="text-center">
                  <p className="text-2xl font-bold text-blue-400">{monitoringStats.totalScans}</p>
                  <p className="text-xs text-gray-400">Total Scans</p>
                </div>
                <div className="text-center">
                  <p className="text-2xl font-bold text-red-400">{monitoringStats.alertsGenerated}</p>
                  <p className="text-xs text-gray-400">Alerts Generated</p>
                </div>
                <div className="text-center">
                  <p className="text-lg font-bold text-green-400">
                    {monitoringStats.nextScanTime ? 
                      new Date(monitoringStats.nextScanTime).toLocaleTimeString() : 
                      'Pending'}
                  </p>
                  <p className="text-xs text-gray-400">Next Scan</p>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Monitoring Alerts */}
        {monitoringAlerts.length > 0 && (
          <Card className="card-glow bg-slate-800/60 border-slate-700/30 mb-8">
            <CardHeader>
              <CardTitle className="text-lg font-semibold text-white flex items-center">
                <TriangleAlert className="w-5 h-5 mr-2 text-yellow-400" />
                Recent Security Alerts ({monitoringAlerts.length})
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="space-y-2 max-h-40 overflow-y-auto">
                {monitoringAlerts.slice(-5).reverse().map((alert, index) => (
                  <div key={index} className="bg-slate-900/50 rounded-lg p-3 border-l-4 border-yellow-500">
                    <div className="flex justify-between items-start">
                      <div>
                        {alert.alerts.map((msg: string, i: number) => (
                          <p key={i} className="text-sm text-gray-300">{msg}</p>
                        ))}
                      </div>
                      <span className="text-xs text-gray-500">
                        {new Date(alert.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        )}

        {/* Scan Progress */}
        {isScanning && (
          <Card className="card-glow bg-slate-800/60 border-slate-700/30 mb-8">
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle className="text-lg font-semibold text-white">Scan Progress</CardTitle>
                <Button 
                  variant="destructive" 
                  size="sm" 
                  onClick={handleStopScan}
                  className="bg-red-500/20 hover:bg-red-500/30 text-red-400 border-red-500/30"
                >
                  <Pause className="w-4 h-4 mr-1" />
                  Pause Scan
                </Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="mb-4">
                <Progress value={scanProgress.percent} className="h-3 mb-2" />
                <div className="flex justify-between text-sm text-gray-400">
                  <span>{scanProgress.status}</span>
                  <span>{Math.round(scanProgress.percent)}%</span>
                </div>
              </div>

              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                <div className="text-center">
                  <p className="text-2xl font-bold text-blue-400">{scanProgress.hostsScanned}</p>
                  <p className="text-xs text-gray-400">Hosts Scanned</p>
                </div>
                <div className="text-center">
                  <p className="text-2xl font-bold text-green-400">{scanProgress.hostsAlive}</p>
                  <p className="text-xs text-gray-400">Hosts Alive</p>
                </div>
                <div className="text-center">
                  <p className="text-2xl font-bold text-yellow-400">{scanProgress.portsFound}</p>
                  <p className="text-xs text-gray-400">Open Ports</p>
                </div>
                <div className="text-center">
                  <p className="text-2xl font-bold text-red-400">{scanProgress.vulnsFound}</p>
                  <p className="text-xs text-gray-400">Vulnerabilities</p>
                </div>
              </div>
            </CardContent>
          </Card>
        )}

        {/* Scan Results */}
        {showResults && scanResults && (
          <div className="space-y-6">
            {/* Network Topology */}
            <Card className="card-glow bg-slate-800/60 border-slate-700/30">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardTitle className="text-lg font-semibold text-white">Network Topology</CardTitle>
                  <div className="flex space-x-2">
                    <Button variant="outline" size="sm">
                      <Search className="w-4 h-4" />
                    </Button>
                    <Button variant="outline" size="sm" onClick={exportCSV}>
                      <Download className="w-4 h-4" />
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <div className="bg-slate-900/50 rounded-lg p-8 text-center border border-slate-700/30">
                  <Network className="w-16 h-16 text-blue-400 mx-auto mb-4" />
                  <p className="text-gray-400">Interactive network topology visualization</p>
                  <p className="text-sm text-gray-500 mt-2">Showing {scanResults.devices.length} discovered devices</p>
                </div>
              </CardContent>
            </Card>

            {/* Discovered Assets */}
            <Card className="card-glow bg-slate-800/60 border-slate-700/30">
              <CardHeader>
                <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between space-y-4 lg:space-y-0">
                  <div>
                    <CardTitle className="text-lg font-semibold text-white">Discovered Assets</CardTitle>
                    <p className="text-sm text-gray-400">Real-time inventory of network devices and services</p>
                  </div>
                  <div className="flex space-x-3">
                    <Select defaultValue="all">
                      <SelectTrigger className="bg-slate-900 border-slate-600/50 text-sm text-white w-[180px]">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="all">All Devices</SelectItem>
                        <SelectItem value="critical">Critical Devices</SelectItem>
                        <SelectItem value="iot">IoT Devices</SelectItem>
                        <SelectItem value="infrastructure">Network Infrastructure</SelectItem>
                      </SelectContent>
                    </Select>
                    <Button 
                      variant="outline" 
                      size="sm" 
                      onClick={exportCSV}
                      className="bg-blue-500/20 hover:bg-blue-500/30 text-blue-400 border-blue-500/30"
                    >
                      <Download className="w-4 h-4 mr-1" />
                      Export CSV
                    </Button>
                    <Button 
                      variant="outline" 
                      size="sm"
                      className="bg-green-500/20 hover:bg-green-500/30 text-green-400 border-green-500/30"
                    >
                      <FileText className="w-4 h-4 mr-1" />
                      Generate Report
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <div className="overflow-x-auto">
                  <table className="w-full">
                    <thead className="bg-slate-900/50">
                      <tr>
                        <th className="text-left p-4 text-sm font-medium text-gray-300">Device</th>
                        <th className="text-left p-4 text-sm font-medium text-gray-300">IP Address</th>
                        <th className="text-left p-4 text-sm font-medium text-gray-300">Status</th>
                        <th className="text-left p-4 text-sm font-medium text-gray-300">OS</th>
                        <th className="text-left p-4 text-sm font-medium text-gray-300">Services</th>
                        <th className="text-left p-4 text-sm font-medium text-gray-300">Risk Level</th>
                        <th className="text-left p-4 text-sm font-medium text-gray-300">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-700/30">
                      {scanResults.devices.map((device, index) => (
                        <tr key={index} className="hover:bg-slate-900/30 transition-colors">
                          <td className="p-4">
                            <div className="flex items-center space-x-3">
                              <div className="status-online w-3 h-3 rounded-full"></div>
                              <div>
                                <p className="font-medium text-white">{device.host}</p>
                                <p className="text-sm text-gray-400">{device.mac}</p>
                              </div>
                            </div>
                          </td>
                          <td className="p-4 font-mono text-gray-300">{device.host}</td>
                          <td className="p-4">
                            <Badge className="bg-green-500/20 text-green-400">Online</Badge>
                          </td>
                          <td className="p-4">
                            <span className="text-sm text-gray-300">
                              {device.osMatches.length > 0 ? device.osMatches[0].name : 'Unknown'}
                            </span>
                          </td>
                          <td className="p-4">
                            <div className="flex flex-wrap gap-1">
                              {device.tcpPorts.slice(0, 3).map((port, portIndex) => (
                                <Badge key={portIndex} variant="outline" className="bg-blue-500/20 text-blue-400 border-blue-500/30">
                                  {port.name}:{port.port}
                                </Badge>
                              ))}
                              {device.tcpPorts.length > 3 && (
                                <Badge variant="outline" className="text-gray-400">
                                  +{device.tcpPorts.length - 3} more
                                </Badge>
                              )}
                            </div>
                          </td>
                          <td className="p-4">
                            <Badge className={`${getSeverityColor(device.riskScore > 75 ? 'critical' : device.riskScore > 50 ? 'high' : device.riskScore > 25 ? 'medium' : 'low')} text-white`}>
                              {device.riskScore > 75 ? 'Critical' : device.riskScore > 50 ? 'High' : device.riskScore > 25 ? 'Medium' : 'Low'}
                            </Badge>
                          </td>
                          <td className="p-4">
                            <Button variant="ghost" size="sm" className="text-blue-400 hover:text-blue-300">
                              <Info className="w-4 h-4 mr-1" />
                              Details
                            </Button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </CardContent>
            </Card>

            {/* Vulnerabilities */}
            <Card className="card-glow bg-slate-800/60 border-slate-700/30">
              <CardHeader>
                <div className="flex items-center justify-between">
                  <CardTitle className="text-lg font-semibold text-white">Vulnerability Assessment</CardTitle>
                  <Select defaultValue="all">
                    <SelectTrigger className="bg-slate-900 border-slate-600/50 text-sm text-white w-[180px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">All Severities</SelectItem>
                      <SelectItem value="critical">Critical Only</SelectItem>
                      <SelectItem value="high">High & Critical</SelectItem>
                      <SelectItem value="exploitable">Exploitable</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {scanResults.devices.flatMap((device, deviceIndex) => 
                    device.tcpPorts.flatMap((port, portIndex) => 
                      port.cves.map((cve, cveIndex) => (
                        <div key={`${deviceIndex}-${portIndex}-${cveIndex}`} className={`vulnerability-${cve.severity.toLowerCase()} bg-slate-900/30 rounded-lg p-4 border border-slate-700/30`}>
                          <div className="flex items-start justify-between">
                            <div className="flex-1">
                              <div className="flex items-center space-x-3 mb-2">
                                <Badge className={`severity-${cve.severity.toLowerCase()} text-white font-bold`}>
                                  {cve.severity}
                                </Badge>
                                <span className="text-white font-semibold">{cve.id}</span>
                                <Badge variant="outline" className="bg-yellow-500/20 text-yellow-400 border-yellow-500/30">
                                  CVSS: {cve.score}
                                </Badge>
                              </div>
                              <h4 className="text-white font-medium mb-2">{cve.id} @ {device.host}:{port.port}</h4>
                              <p className="text-gray-400 text-sm mb-3">{cve.description}</p>
                              <div className="flex items-center space-x-4 text-sm">
                                <span className="text-gray-500">Affected Service: {port.product}</span>
                                {cve.severity === 'CRITICAL' && (
                                  <span className="text-yellow-400">⚡ High Priority</span>
                                )}
                              </div>
                            </div>
                            <div className="flex flex-col space-y-2 ml-4">
                              <Button size="sm" variant="outline" className="bg-red-500/20 hover:bg-red-500/30 text-red-400 border-red-500/30">
                                <Shield className="w-4 h-4 mr-1" />
                                Remediate
                              </Button>
                              <Button size="sm" variant="outline" className="bg-slate-700/50 hover:bg-slate-700/70 text-gray-300 border-slate-600">
                                <Info className="w-4 h-4 mr-1" />
                                Details
                              </Button>
                            </div>
                          </div>
                          {cve.severity === 'CRITICAL' && (
                            <div className="mt-4 p-3 bg-red-500/10 rounded border border-red-500/30">
                              <p className="text-red-400 text-sm font-medium mb-1">
                                <TriangleAlert className="w-4 h-4 inline mr-1" />
                                Immediate Action Required
                              </p>
                              <p className="text-gray-300 text-sm">{cve.remediation}</p>
                            </div>
                          )}
                        </div>
                      ))
                    )
                  )}
                </div>
              </CardContent>
            </Card>
          </div>
        )}
      </div>

      {/* Floating Action Menu */}
      <div className="fixed bottom-6 right-6 z-50">
        <div className="flex flex-col space-y-3">
          <Button 
            onClick={isScanning ? handleStopScan : handleStartScan}
            disabled={connectionStatus !== 'connected'}
            className={`p-3 rounded-full shadow-lg transition-all duration-300 ${isScanning ? 'bg-red-500/90 hover:bg-red-500' : 'bg-blue-500/90 hover:bg-blue-500 pulse-glow'}`}
          >
            {isScanning ? <Pause className="w-5 h-5" /> : <Play className="w-5 h-5" />}
          </Button>
          <Button variant="outline" className="bg-slate-700/90 hover:bg-slate-700 p-3 rounded-full shadow-lg">
            <Download className="w-5 h-5" />
          </Button>
          <Button variant="outline" className="bg-slate-700/90 hover:bg-slate-700 p-3 rounded-full shadow-lg">
            <Settings className="w-5 h-5" />
          </Button>
        </div>
      </div>
    </div>
  );
}
