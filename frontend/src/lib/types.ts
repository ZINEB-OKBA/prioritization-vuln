export type Decision = "act" | "attend" | "track_star" | "track";
export type Statut = "open" | "in_progress" | "fixed" | "accepted" | "false_positive";

export type Facteur = { factor: string; value: unknown; points: number; max: number; label: string };

export type Faille = {
  id: number;
  asset_id: string;
  asset: string;
  criticality: string;
  exposure: string;
  component: string;
  version: string;
  vuln_key: string;
  cve_id: string | null;
  fixed_version: string | null;
  status: Statut;
  evidence: {
    avis: string;
    url: string;
    resume?: string;
    introduite?: string | null;
    corrigee?: string | null;
    verifiee?: boolean;
    version_installee: string;
  } | null;
  decision: Decision;
  decision_label: string;
  decision_rank: number;
  rule_id: string;
  score: number;
  factors: Facteur[];
  reasons: string[];
  missing_data: string[];
  config_version: number;
  computed_at: string;
  cvss3_score: number | null;
  cvss3_severity: string | null;
  epss_score: number | null;
  is_kev: boolean;
};

export type Page<T> = { total: number; items: T[]; plafonne?: boolean };

export type Actif = {
  asset_id: string;
  name: string;
  asset_type: string | null;
  environment: string;
  exposure: string;
  criticality: string;
  owner: string | null;
  sbom_file: string | null;
  sbom_imported_at: string | null;
  composants: number;
  failles: number;
  act: number;
  attend: number;
  score_max: number | null;
};
