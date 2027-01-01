export type SarifLevel = 'error' | 'warning' | 'note';

export interface SarifArtifactLocation {
  uri: string;
  uriBaseId?: string;
}

export interface SarifRegion {
  startLine: number;
}

export interface SarifPhysicalLocation {
  artifactLocation: SarifArtifactLocation;
  region: SarifRegion;
}

export interface SarifLocation {
  physicalLocation: SarifPhysicalLocation;
}

export interface SarifThreadFlowLocation {
  location?: {
    physicalLocation?: {
      artifactLocation?: { uri?: string; uriBaseId?: string };
      region?: { startLine?: number };
    };
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export interface SarifThreadFlow {
  locations?: SarifThreadFlowLocation[];
  [key: string]: unknown;
}

export interface SarifCodeFlow {
  threadFlows?: SarifThreadFlow[];
  [key: string]: unknown;
}

export interface SarifRule {
  id: string;
  name?: string;
  helpUri?: string;
  properties?: {
    tags?: unknown[];
    [key: string]: unknown;
  };
}

export interface SarifResult {
  ruleId: string;
  level: SarifLevel;
  message: { text: string };
  locations: SarifLocation[];
  partialFingerprints?: {
    primaryLocationLineHash?: string;
  };
  codeFlows?: SarifCodeFlow[];
}

export interface SarifRun {
  tool: {
    driver: {
      name: string;
      informationUri?: string;
      rules?: SarifRule[];
    };
  };
  columnKind?: string;
  originalUriBaseIds?: Record<string, { uri: string }>;
  results: SarifResult[];
}

export interface SarifLog {
  $schema?: string;
  version?: string;
  runs: SarifRun[];
}

export interface ToolCounts {
  errors: number;
  warnings: number;
  notes: number;
}

export interface ScanCounts {
  errors: number;
  warnings: number;
  notes: number;
  total: number;
  byTool: Record<string, ToolCounts>;
}

export interface ScanMeta {
  changedFilesOnly: boolean;
  changedFileCount: number;
  changedFilesSource: string | null;
  prNumber: number | null;
  excludePatterns: string[];
  filteredOut: number;
}

export interface GitHubConfig {
  token: string;
  api: string;
  repo: string;
}

export interface GitHubEvent {
  pull_request?: {
    number?: number;
    head?: { sha?: string; ref?: string };
    base?: { sha?: string; ref?: string };
  };
  issue?: {
    number?: number;
    pull_request?: unknown;
  };
  ref?: string;
  [key: string]: unknown;
}

export interface HttpResponse<T = unknown> {
  status: number;
  body: T | null;
  raw: string;
  headers: Record<string, string | string[] | undefined>;
}

export interface ChangedFilesResolution {
  active: boolean;
  reason: string | null;
  files: string[] | null;
  pr: number | null;
  source: string | null;
}
