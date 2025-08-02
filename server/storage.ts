import { type ScanResult, type ScanProgress } from "@shared/schema";

// Storage interface for network vulnerability scanner
export interface IStorage {
  storeScanResult(result: ScanResult): Promise<void>;
  getLatestScanResult(): Promise<ScanResult | null>;
  getScanHistory(): Promise<ScanResult[]>;
}

export class MemStorage implements IStorage {
  private scanResults: ScanResult[] = [];

  async storeScanResult(result: ScanResult): Promise<void> {
    this.scanResults.push(result);
    // Keep only the last 10 scan results
    if (this.scanResults.length > 10) {
      this.scanResults = this.scanResults.slice(-10);
    }
  }

  async getLatestScanResult(): Promise<ScanResult | null> {
    return this.scanResults.length > 0 ? this.scanResults[this.scanResults.length - 1] : null;
  }

  async getScanHistory(): Promise<ScanResult[]> {
    return [...this.scanResults];
  }
}

export const storage = new MemStorage();
