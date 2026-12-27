/** Explication d'une priorité : critères, justification, preuve de correspondance et statut. */
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { api } from "@/lib/api";
import { dateHeure, DECISIONS, nombre, STATUTS } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { Faille, Statut } from "@/lib/types";
import { Alerte, Choix, PastilleDecision } from "./ui";

const NOMS: Record<string, string> = {
  cvss: "Gravité (CVSS)",
  epss: "Probabilité d'exploitation (EPSS)",
  kev: "Exploitation avérée (KEV)",
  criticality: "Criticité de l'actif",
  exposure: "Exposition de l'actif",
};

export function Criteres({ faille }: { faille: Faille }) {
  return (
    <dl className="space-y-2.5">
      {faille.factors.map((f) => (
        <div key={f.factor}>
          <div className="flex justify-between gap-3">
            <dt>{NOMS[f.factor]}</dt>
            <dd className="tabular-nums">
              <strong>{nombre(f.points)}</strong> <span className="text-encre-2">sur {nombre(f.max)}</span>
            </dd>
          </div>
          <div className="mt-1 h-1.5 rounded-full bg-creux" title={f.label}>
            <div className="h-full rounded-full bg-accent" style={{ width: `${f.max ? (100 * f.points) / f.max : 0}%` }} />
          </div>
        </div>
      ))}
    </dl>
  );
}

export function StatutFaille({ faille }: { faille: Faille }) {
  const { peut } = useSession();
  const cache = useQueryClient();
  const m = useMutation({
    mutationFn: (status: Statut) => api(`/priorisation/findings/${faille.id}`, "PATCH", { status }),
    onSuccess: () => cache.invalidateQueries(),
  });
  if (!peut("analyste")) return <>{STATUTS[faille.status]}</>;
  return (
    <>
      <Choix
        aria-label="Statut de traitement"
        className="w-32"
        options={STATUTS}
        value={m.isPending ? m.variables : faille.status}
        disabled={m.isPending}
        onChange={(e) => m.mutate(e.target.value as Statut)}
      />
      {m.error && <Alerte>{m.error.message}</Alerte>}
    </>
  );
}

export function FicheFaille({ faille: f }: { faille: Faille }) {
  const e = f.evidence;
  return (
    <article className="rounded-lg border border-bord">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-bord px-4 py-3">
        <div>
          <div className="font-semibold">{f.asset}</div>
          <div className="text-encre-2">
            {f.component} <span className="font-mono text-[13px]">{f.version}</span>
          </div>
        </div>
        <div className="flex items-center gap-4">
          <PastilleDecision decision={f.decision} />
          <span className="text-2xl font-semibold tabular-nums" style={{ color: DECISIONS[f.decision].texte }}>
            {nombre(f.score)}
          </span>
        </div>
      </div>
      <div className="grid gap-5 p-4 xl:grid-cols-2">
        <Criteres faille={f} />
        <ul className="space-y-1.5 text-[13px] leading-relaxed">
          {f.reasons.map((r) => (
            <li key={r}>{r}</li>
          ))}
        </ul>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-bord px-4 py-3 text-[13px] text-encre-2">
        <div className="space-y-0.5">
          {e && (
            <div>
              Correspondance :{" "}
              {e.introduite != null && e.verifiee
                ? `version affectée depuis ${e.introduite === "0" ? "l'origine" : e.introduite}${e.corrigee ? `, corrigée en ${e.corrigee}` : ""}`
                : e.verifiee
                  ? "version citée dans l'avis"
                  : "signalée par OSV, plage non vérifiée localement"}{" "}
              <a href={e.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent underline">
                {e.avis} <ExternalLink className="size-3" />
              </a>
            </div>
          )}
          <div>
            Calculé le {dateHeure(f.computed_at)}, configuration version {f.config_version}
          </div>
        </div>
        <StatutFaille faille={f} />
      </div>
    </article>
  );
}
