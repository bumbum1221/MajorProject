import { z } from "zod";

export const scanConfigSchema = z.object({
  networkRange: z.string().min(1, "Network range is required"),
  scanType: z.enum(["unauthenticated", "authenticated", "passive"]),
  scanIntensity: z.enum(["stealth", "normal", "aggressive", "insane"]),
  continuousMonitoring: z.boolean().default(false),
  monitoringInterval: z.number().min(5).max(1440).default(60), // minutes, 5 min to 24 hours
  versionDetection: z.boolean().default(true),
  osDetection: z.boolean().default(true),
});

export const vulnerabilitySchema = z.object({
  id: z.string(),
  severity: z.enum(["LOW", "MEDIUM", "HIGH", "CRITICAL"]),
  score: z.number(),
  description: z.string(),
  remediation: z.string(),
});

export const portSchema = z.object({
  port: z.number(),
  state: z.string(),
  name: z.string(),
  product: z.string(),
  version: z.string(),
  cves: z.array(vulnerabilitySchema),
});

export const deviceSchema = z.object({
  host: z.string(),
  mac: z.string(),
  state: z.string(),
  osMatches: z.array(z.object({
    name: z.string(),
    accuracy: z.number().optional(),
  })),
  tcpPorts: z.array(portSchema),
  riskScore: z.number(),
});

export const scanProgressSchema = z.object({
  percent: z.number(),
  status: z.string(),
  hostsScanned: z.number().default(0),
  hostsAlive: z.number().default(0),
  portsFound: z.number().default(0),
  vulnsFound: z.number().default(0),
});

export const scanResultSchema = z.object({
  devices: z.array(deviceSchema),
  totalAssets: z.number(),
  criticalVulns: z.number(),
  riskScore: z.number(),
  scanTimestamp: z.string(),
  scanId: z.string().optional(),
  changes: z.object({
    newDevices: z.array(deviceSchema).default([]),
    removedDevices: z.array(z.string()).default([]), // host IPs
    changedDevices: z.array(z.object({
      host: z.string(),
      changes: z.array(z.string())
    })).default([]),
    newVulnerabilities: z.array(z.object({
      host: z.string(),
      port: z.number(),
      vulnerability: vulnerabilitySchema
    })).default([])
  }).optional()
});

export const monitoringStatusSchema = z.object({
  isActive: z.boolean(),
  nextScanTime: z.string().optional(),
  intervalMinutes: z.number().optional(),
  lastScanTime: z.string().optional(),
  totalScans: z.number().default(0),
  alertsGenerated: z.number().default(0)
});

export type ScanConfig = z.infer<typeof scanConfigSchema>;
export type Vulnerability = z.infer<typeof vulnerabilitySchema>;
export type Port = z.infer<typeof portSchema>;
export type Device = z.infer<typeof deviceSchema>;
export type ScanProgress = z.infer<typeof scanProgressSchema>;
export type ScanResult = z.infer<typeof scanResultSchema>;
export type MonitoringStatus = z.infer<typeof monitoringStatusSchema>;
