import type { Decision, Statut } from "./types";

export const DECISIONS: Record<Decision, { label: string; couleur: string; texte: string }> = {
  act: { label: "Agir", couleur: "var(--act)", texte: "var(--act-texte)" },
  attend: { label: "Surveiller de près", couleur: "var(--attend)", texte: "var(--attend-texte)" },
  track_star: { label: "Planifier", couleur: "var(--track-star)", texte: "var(--track-star-texte)" },
  track: { label: "Suivre", couleur: "var(--track)", texte: "var(--track-texte)" },
};
export const ORDRE: Decision[] = ["act", "attend", "track_star", "track"];

export const STATUTS: Record<Statut, string> = {
  open: "Ouverte",
  in_progress: "En cours",
  fixed: "Corrigée",
  accepted: "Risque accepté",
  false_positive: "Faux positif",
};
export const SEVERITES: Record<string, string> = {
  CRITICAL: "Critique",
  HIGH: "Élevée",
  MEDIUM: "Moyenne",
  LOW: "Faible",
  NONE: "Nulle",
  INCONNUE: "Sans score",
};
export const CRITICITES: Record<string, string> = { critical: "Critique", high: "Élevée", medium: "Moyenne", low: "Faible" };
export const EXPOSITIONS: Record<string, string> = { internet: "Internet", internal: "Interne", isolated: "Isolé" };
export const ENVIRONNEMENTS: Record<string, string> = {
  production: "Production",
  staging: "Préproduction",
  development: "Développement",
};
export const ROLES: Record<string, string> = { admin: "Administrateur", analyste: "Analyste", lecteur: "Lecteur" };

const nf = new Intl.NumberFormat("fr-FR", { maximumFractionDigits: 1 });
export const nombre = (v: number | null | undefined) => (v == null ? "–" : nf.format(v));
export const pourcent = (v: number | null | undefined) =>
  v == null ? "–" : v > 0 && v < 0.001 ? "< 0,1 %" : `${nf.format(v * 100)} %`;
export const date = (v: string | null | undefined) => (v ? new Date(v).toLocaleDateString("fr-FR") : "–");
export const dateHeure = (v: string | null | undefined) =>
  v ? new Date(v).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }) : "–";
export const pluriel = (n: number, un: string, plusieurs = `${un}s`) => `${nombre(n)} ${n > 1 ? plusieurs : un}`;
