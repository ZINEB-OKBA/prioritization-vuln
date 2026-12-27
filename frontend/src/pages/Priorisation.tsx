import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Calculator, ChevronDown, ChevronRight, Download } from "lucide-react";
import { Fragment, useState } from "react";
import { FicheFaille, StatutFaille } from "@/components/Faille";
import FicheCve, { LienCve } from "@/components/FicheCve";
import { Alerte, Attente, Bouton, Carte, Case, Choix, cn, EnTete, Kev, Pages, PastilleDecision, Tableau, Vide } from "@/components/ui";
import { Recherche, useFiltres } from "@/components/Filtres";
import { api, params, requete } from "@/lib/api";
import { DECISIONS, nombre, ORDRE, pluriel } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { Actif, Decision, Faille, Page } from "@/lib/types";

const PAS = 25;
type Remediation = {
  asset_id: string;
  asset: string;
  component: string;
  version: string;
  version_cible: string | null;
  saut_majeur: boolean;
  version_kev: string | null;
  failles: number;
  corrigees: number;
  kev: number;
  decision: Decision;
  score_max: number;
};

export default function Priorisation() {
  const f = useFiltres();
  const { peut } = useSession();
  const cache = useQueryClient();
  const vue = f.lire("vue") || "failles";
  const actifs = useQuery({ queryKey: ["actifs"], queryFn: () => api<Actif[]>("/inventaire/assets") });
  const calcul = useMutation({
    mutationFn: () => api<{ scored: number }>("/priorisation/refresh", "POST"),
    onSuccess: () => cache.invalidateQueries(),
  });
  const export_ = useMutation({
    mutationFn: async () => {
      const r = await requete(`/priorisation/export.csv${params({ decision: f.lire("decision"), asset: f.lire("asset") })}`);
      const url = URL.createObjectURL(await r.blob());
      const a = Object.assign(document.createElement("a"), { href: url, download: "priorisation.csv" });
      a.click();
      URL.revokeObjectURL(url);
    },
  });

  return (
    <>
      <EnTete titre="Priorisation" note="Les failles de l'inventaire, dans l'ordre où les traiter.">
        <Bouton variante="contour" onClick={() => export_.mutate()} occupe={export_.isPending}>
          <Download /> Exporter en CSV
        </Bouton>
        {peut("analyste") && (
          <Bouton onClick={() => calcul.mutate()} occupe={calcul.isPending}>
            <Calculator /> Recalculer
          </Bouton>
        )}
      </EnTete>
      <div className="mb-4 space-y-2 empty:hidden">
        {(calcul.error || export_.error) && <Alerte>{(calcul.error ?? export_.error)?.message}</Alerte>}
        {calcul.data && <Alerte ton="info">{pluriel(calcul.data.scored, "faille recalculée", "failles recalculées")}.</Alerte>}
      </div>

      <Carte>
        <div className="flex gap-1 border-b border-bord px-2 pt-2" role="tablist">
          {[
            ["failles", "Par faille"],
            ["composants", "Par mise à jour à faire"],
          ].map(([v, l]) => (
            <button
              key={v}
              type="button"
              role="tab"
              aria-selected={vue === v}
              onClick={() => f.changer({ vue: v })}
              className={cn(
                "-mb-px border-b-2 px-3 py-2",
                vue === v ? "border-accent font-semibold" : "border-transparent text-encre-2 hover:text-encre",
              )}
            >
              {l}
            </button>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2 p-3">
          {vue === "failles" && (
            <>
              <Recherche valeur={f.lire("q")} changer={(q) => f.changer({ q })} placeholder="CVE ou composant" />
              <Choix
                aria-label="Décision"
                className="w-auto"
                vide="Toutes les décisions"
                options={Object.fromEntries(ORDRE.map((d) => [d, DECISIONS[d].label]))}
                value={f.lire("decision")}
                onChange={(e) => f.changer({ decision: e.target.value })}
              />
            </>
          )}
          <Choix
            aria-label="Actif"
            className="w-auto"
            vide="Tous les actifs"
            options={Object.fromEntries((actifs.data ?? []).map((a) => [a.asset_id, a.name]))}
            value={f.lire("asset")}
            onChange={(e) => f.changer({ asset: e.target.value })}
          />
          {vue === "failles" && (
            <>
              <Case label="Exploitées (KEV)" checked={!!f.lire("kev")} onChange={(e) => f.changer({ kev: e.target.checked })} />
              <Case
                label="Correctif disponible"
                checked={!!f.lire("fixable")}
                onChange={(e) => f.changer({ fixable: e.target.checked })}
              />
            </>
          )}
        </div>
        {vue === "failles" ? <Failles f={f} /> : <MisesAJour actif={f.lire("asset")} />}
      </Carte>
      <FicheCve />
    </>
  );
}

function Failles({ f }: { f: ReturnType<typeof useFiltres> }) {
  const [ouverte, setOuverte] = useState<number | null>(null);
  const q = params({
    ...Object.fromEntries(["q", "decision", "asset", "kev", "fixable"].map((c) => [c, f.lire(c)])),
    limit: PAS,
    offset: f.debut,
  });
  const { data, error, isPlaceholderData } = useQuery({
    queryKey: ["failles", q],
    queryFn: () => api<Page<Faille>>(`/priorisation/findings${q}`),
    placeholderData: (p) => p,
  });
  if (error) return <div className="p-4"><Alerte>{error.message}</Alerte></div>;
  if (!data) return <Attente lignes={8} />;
  if (!data.items.length) return <Vide>Aucune faille ne correspond à ces filtres.</Vide>;
  return (
    <div className={isPlaceholderData ? "opacity-60" : ""}>
      <Tableau>
        <thead>
          <tr>
            <th aria-label="Détail" />
            <th>Score</th>
            <th>Décision</th>
            <th>Vulnérabilité</th>
            <th>Actif et composant</th>
            <th>Correctif</th>
            <th>Statut</th>
          </tr>
        </thead>
        <tbody>
          {data.items.map((x) => (
            <Fragment key={x.id}>
              <tr>
                <td className="w-10 pr-0!">
                  <Bouton
                    variante="discret"
                    taille="petit"
                    className="px-1.5"
                    aria-expanded={ouverte === x.id}
                    aria-label={`Justification de ${x.vuln_key}`}
                    onClick={() => setOuverte(ouverte === x.id ? null : x.id)}
                  >
                    {ouverte === x.id ? <ChevronDown /> : <ChevronRight />}
                  </Bouton>
                </td>
                <td className="text-base font-semibold tabular-nums">{nombre(x.score)}</td>
                <td>
                  <PastilleDecision decision={x.decision} />
                </td>
                <td>
                  <div className="flex items-center gap-2">
                    <LienCve id={x.vuln_key} /> {x.is_kev && <Kev />}
                  </div>
                </td>
                <td>
                  {x.asset}
                  <div className="text-[13px] text-encre-2">
                    {x.component} <span className="font-mono">{x.version}</span>
                  </div>
                </td>
                <td className="font-mono text-[13px]">{x.fixed_version ?? <span className="text-encre-2">Aucun</span>}</td>
                <td>
                  <StatutFaille faille={x} />
                </td>
              </tr>
              {ouverte === x.id && (
                <tr>
                  <td colSpan={7} className="border-t-0! pt-0!">
                    <FicheFaille faille={x} />
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </Tableau>
      <Pages total={data.total} debut={f.debut} pas={PAS} aller={f.aller} />
    </div>
  );
}

function MisesAJour({ actif }: { actif: string }) {
  const { data, error } = useQuery({
    queryKey: ["remediation", actif],
    queryFn: () => api<Remediation[]>(`/priorisation/remediation${params({ asset: actif })}`),
  });
  if (error) return <div className="p-4"><Alerte>{error.message}</Alerte></div>;
  if (!data) return <Attente />;
  if (!data.length) return <Vide>Aucune mise à jour à faire.</Vide>;
  return (
    <Tableau>
      <thead>
        <tr>
          <th>Ordre</th>
          <th>Composant</th>
          <th>Mise à jour conseillée</th>
          <th>Failles corrigées</th>
          <th>Décision la plus urgente</th>
          <th>Score maximal</th>
        </tr>
      </thead>
      <tbody>
        {data.map((r, i) => (
          <tr key={`${r.asset_id}/${r.component}/${r.version}`}>
            <td className="tabular-nums">{i + 1}</td>
            <td>
              <span className="font-medium">{r.component}</span>
              <div className="text-[13px] text-encre-2">{r.asset}</div>
            </td>
            <td>
              <span className="font-mono text-[13px]">
                {r.version} → {r.version_cible ?? "aucun correctif connu"}
              </span>
              {r.saut_majeur && <div className="text-[13px] text-encre-2">Changement de version majeure : à tester</div>}
              {r.version_kev && r.version_kev !== r.version_cible && (
                <div className="text-[13px] text-encre-2">
                  Au minimum <span className="font-mono">{r.version_kev}</span> pour les failles exploitées
                </div>
              )}
            </td>
            <td className="tabular-nums">
              {r.corrigees} sur {r.failles}
              {r.kev > 0 && <div className="text-[13px] text-act-texte">dont {r.kev} dans KEV</div>}
            </td>
            <td>
              <PastilleDecision decision={r.decision} />
            </td>
            <td className="tabular-nums">{nombre(r.score_max)}</td>
          </tr>
        ))}
      </tbody>
    </Tableau>
  );
}
