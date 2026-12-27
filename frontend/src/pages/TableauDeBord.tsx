import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import FicheCve, { LienCve } from "@/components/FicheCve";
import MiseAJour from "@/components/MiseAJour";
import { Alerte, Attente, Carte, EnTete, Kev, Tableau, TitreCarte, Vide } from "@/components/ui";
import { api } from "@/lib/api";
import { dateHeure, DECISIONS, nombre, ORDRE, pluriel, SEVERITES } from "@/lib/format";
import type { Decision, Faille } from "@/lib/types";

type Compte = Record<Decision, number>;
type Donnees = {
  totaux: { cve: number; kev: number; maj: string | null; actifs: number; composants: number };
  severites: { severite: string; total: number }[];
  decisions: { decision: Decision; total: number; kev: number }[];
  actifs: (Compte & { asset_id: string; name: string; total: number; score_max: number })[];
  historique: (Compte & { run_id: number; date: string })[];
  publications: { mois: string; total: number; critiques: number }[];
  a_traiter: Faille[];
};

function Infobulle({ active, payload, label, titre }: any) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-md border border-bord bg-surface px-3 py-2 text-[13px] shadow-md">
      <div className="mb-1 font-medium">{titre ? titre(label) : label}</div>
      {payload.map((p: any) => (
        <div key={p.dataKey} className="flex items-center gap-2">
          <span className="size-2.5 rounded-[3px]" style={{ background: p.color }} />
          {p.name} <strong className="ml-auto pl-3 tabular-nums">{nombre(p.value)}</strong>
        </div>
      ))}
    </div>
  );
}

const Legende = () => (
  <ul className="flex flex-wrap gap-x-4 gap-y-1 px-4 pb-3 text-[13px] text-encre-2">
    {ORDRE.map((d) => (
      <li key={d} className="flex items-center gap-1.5">
        <span className="size-2.5 rounded-[3px]" style={{ background: DECISIONS[d].couleur }} />
        {DECISIONS[d].label}
      </li>
    ))}
  </ul>
);

const Chiffre = ({ valeur, children }: { valeur: number; children: ReactNode }) => (
  <div>
    <div className="text-xl font-semibold tabular-nums">{nombre(valeur)}</div>
    <div className="text-[13px] text-encre-2">{children}</div>
  </div>
);

const axe = { tickLine: false, axisLine: false, tick: { fill: "var(--encre-2)", fontSize: 12 } } as const;
const mois = (m: string) => new Date(`${m}-01T00:00`).toLocaleDateString("fr-FR", { month: "short", year: "2-digit" });

export default function TableauDeBord() {
  const { data, error } = useQuery({ queryKey: ["dashboard"], queryFn: () => api<Donnees>("/priorisation/dashboard") });
  if (error) return <Alerte>{error.message}</Alerte>;
  if (!data) return <Attente lignes={10} />;

  const parDecision = Object.fromEntries(data.decisions.map((d) => [d.decision, d]));
  const total = data.decisions.reduce((s, d) => s + d.total, 0);
  const urgentes = parDecision.act?.total ?? 0;
  const sevMax = Math.max(...data.severites.map((s) => s.total), 1);

  return (
    <>
      <EnTete titre="Tableau de bord" note={`Données mises à jour le ${dateHeure(data.totaux.maj)}`}>
        <MiseAJour />
      </EnTete>

      <Carte className="mb-4 overflow-hidden">
        <div className="grid gap-6 p-5 lg:grid-cols-[1fr_auto]">
          <div>
            <p className="text-lg">
              {total === 0 ? (
                "Aucune faille priorisée. Ajoute un actif, puis lance une mise à jour."
              ) : urgentes ? (
                <>
                  <strong>{pluriel(urgentes, "faille")}</strong> à corriger immédiatement, sur {nombre(total)} ouvertes.
                </>
              ) : (
                <>Rien à corriger immédiatement, sur {pluriel(total, "faille ouverte", "failles ouvertes")}.</>
              )}
            </p>
            <div className="mt-4 flex h-3 gap-0.5" aria-hidden>
              {ORDRE.map(
                (d) =>
                  parDecision[d] && (
                    <div
                      key={d}
                      className="min-w-1.5 rounded-[3px]"
                      style={{ background: DECISIONS[d].couleur, flexGrow: parDecision[d].total, flexBasis: 0 }}
                    />
                  ),
              )}
            </div>
            <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
              {ORDRE.map((d) => (
                <Link key={d} to={`/priorites?decision=${d}`} className="-mx-2 rounded-md px-2 py-1.5 hover:bg-creux">
                  <div className="text-3xl font-semibold tabular-nums" style={{ color: DECISIONS[d].texte }}>
                    {nombre(parDecision[d]?.total ?? 0)}
                  </div>
                  <div>{DECISIONS[d].label}</div>
                  <div className="text-xs text-encre-2">dont {nombre(parDecision[d]?.kev ?? 0)} exploitées (KEV)</div>
                </Link>
              ))}
            </div>
          </div>
          <div className="grid grid-cols-2 content-start gap-x-8 gap-y-4 border-bord max-lg:border-t max-lg:pt-4 lg:border-l lg:pl-6">
            <Chiffre valeur={data.totaux.actifs}>actifs</Chiffre>
            <Chiffre valeur={data.totaux.composants}>composants</Chiffre>
            <Chiffre valeur={data.totaux.cve}>CVE en base</Chiffre>
            <Chiffre valeur={data.totaux.kev}>CVE dans KEV</Chiffre>
          </div>
        </div>
      </Carte>

      <div className="grid gap-4 lg:grid-cols-5">
        <Carte className="min-w-0 lg:col-span-3">
          <TitreCarte
            action={
              <Link to="/priorites" className="whitespace-nowrap text-accent hover:underline">
                Tout voir
              </Link>
            }
          >
            À traiter en premier
          </TitreCarte>
          {data.a_traiter.length ? (
            <Tableau>
              <tbody>
                {data.a_traiter.map((f) => (
                  <tr key={f.id}>
                    <td className="font-semibold tabular-nums" style={{ color: DECISIONS[f.decision].texte }}>
                      {nombre(f.score)}
                    </td>
                    <td>
                      <div className="flex items-center gap-2">
                        <LienCve id={f.vuln_key} /> {f.is_kev && <Kev />}
                      </div>
                      <div className="text-[13px] text-encre-2">{f.asset}</div>
                    </td>
                    <td>
                      {f.component} <span className="font-mono text-[13px]">{f.version}</span>
                      <div className="text-[13px] text-encre-2">
                        {f.fixed_version ? `Passer à ${f.fixed_version}` : "Pas de correctif connu"}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </Tableau>
          ) : (
            <Vide>Aucune faille ouverte.</Vide>
          )}
        </Carte>

        <Carte className="min-w-0 lg:col-span-2">
          <TitreCarte note="Failles ouvertes par décision">État des actifs</TitreCarte>
          <Legende />
          <ul className="space-y-3 px-4 pb-4">
            {data.actifs.map((a) => (
              <li key={a.asset_id}>
                <div className="flex justify-between gap-2">
                  <Link to={`/actifs/${a.asset_id}`} className="truncate font-medium hover:underline">
                    {a.name}
                  </Link>
                  <span className="text-encre-2 tabular-nums">{nombre(a.total)}</span>
                </div>
                <div className="mt-1 flex h-2 gap-0.5">
                  {a.total === 0 && <div className="w-full rounded-[3px] bg-creux" />}
                  {ORDRE.map(
                    (d) =>
                      a[d] > 0 && (
                        <div
                          key={d}
                          title={`${DECISIONS[d].label} : ${a[d]}`}
                          className="min-w-1.5 rounded-[3px]"
                          style={{ background: DECISIONS[d].couleur, flexGrow: a[d], flexBasis: 0 }}
                        />
                      ),
                  )}
                </div>
              </li>
            ))}
          </ul>
        </Carte>

        <Carte className="min-w-0 lg:col-span-3">
          <TitreCarte note="CVE publiées par mois, douze derniers mois">Nouvelles vulnérabilités</TitreCarte>
          <div className="h-56 pr-4 pb-2">
            <ResponsiveContainer>
              <BarChart data={data.publications} barCategoryGap="25%">
                <CartesianGrid vertical={false} stroke="var(--bord)" />
                <XAxis dataKey="mois" tickFormatter={mois} {...axe} />
                <YAxis tickFormatter={(v) => nombre(v)} width={58} {...axe} />
                <Tooltip content={<Infobulle titre={mois} />} cursor={{ fill: "var(--creux)" }} />
                <Bar dataKey="total" name="CVE publiées" fill="var(--track-star)" radius={[4, 4, 0, 0]} maxBarSize={28} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </Carte>

        <Carte className="lg:col-span-2">
          <TitreCarte note="Toutes les CVE de la base, CVSS v3">Répartition par sévérité</TitreCarte>
          <ul className="space-y-2.5 px-4 pb-4">
            {["CRITICAL", "HIGH", "MEDIUM", "LOW", "INCONNUE"].map((s) => {
              const n = data.severites.find((x) => x.severite === s)?.total ?? 0;
              return (
                <li key={s}>
                  <Link to={`/vulnerabilites?severite=${s}`} className="block rounded hover:bg-creux">
                    <div className="flex justify-between">
                      <span>{SEVERITES[s]}</span>
                      <span className="tabular-nums">{nombre(n)}</span>
                    </div>
                    <div className="mt-1 h-2">
                      <div className="h-full rounded-[3px] bg-accent" style={{ width: `${(100 * n) / sevMax}%` }} />
                    </div>
                  </Link>
                </li>
              );
            })}
          </ul>
        </Carte>

        {data.historique.length > 1 && (
          <Carte className="min-w-0 lg:col-span-5">
            <TitreCarte note="Failles ouvertes à chaque calcul des priorités">Évolution</TitreCarte>
            <Legende />
            <div className="h-56 pr-4 pb-2">
              <ResponsiveContainer>
                <AreaChart data={data.historique.map((h) => ({ ...h, quand: dateHeure(h.date) }))}>
                  <CartesianGrid vertical={false} stroke="var(--bord)" />
                  <XAxis dataKey="quand" minTickGap={40} {...axe} />
                  <YAxis width={48} allowDecimals={false} {...axe} />
                  <Tooltip content={<Infobulle />} />
                  {[...ORDRE].reverse().map((d) => (
                    <Area
                      key={d}
                      type="linear"
                      stackId="1"
                      dataKey={(h) => h[d] ?? 0}
                      name={DECISIONS[d].label}
                      stroke="var(--surface)"
                      strokeWidth={2}
                      fill={DECISIONS[d].couleur}
                      fillOpacity={1}
                      isAnimationActive={false}
                    />
                  ))}
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </Carte>
        )}
      </div>
      <FicheCve />
    </>
  );
}
