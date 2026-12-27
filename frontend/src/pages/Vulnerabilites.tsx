import { useQuery } from "@tanstack/react-query";
import FicheCve, { LienCve } from "@/components/FicheCve";
import { Recherche, useFiltres } from "@/components/Filtres";
import { Alerte, Attente, Carte, Case, Choix, EnTete, Kev, Pages, Severite, Tableau, Vide } from "@/components/ui";
import { api, params } from "@/lib/api";
import { date, pourcent, SEVERITES } from "@/lib/format";
import type { Page } from "@/lib/types";

const PAS = 25;
type Cve = {
  cve_id: string;
  published: string;
  description: string;
  cvss3_score: number | null;
  cvss3_severity: string | null;
  epss_score: number | null;
  is_kev: boolean;
  cwe_main: string | null;
  cwe_name: string | null;
  classe_t1: string | null;
  actifs: number;
};

export default function Vulnerabilites() {
  const f = useFiltres();
  const q = params({
    ...Object.fromEntries(
      ["q", "severite", "kev", "inventaire", "cvss_min", "epss_min", "tri"].map((c) => [c, f.lire(c)]),
    ),
    limit: PAS,
    offset: f.debut,
  });
  const { data, error, isPlaceholderData } = useQuery({
    queryKey: ["cves", q],
    queryFn: () => api<Page<Cve>>(`/priorisation/cves${q}`),
    placeholderData: (p) => p,
  });
  return (
    <>
      <EnTete titre="Vulnérabilités" note="Toutes les CVE collectées, avec leurs signaux de menace." />
      <Carte>
        <div className="flex flex-wrap items-center gap-2 p-3">
          <Recherche valeur={f.lire("q")} changer={(v) => f.changer({ q: v })} placeholder="CVE-2024-… ou mots de la description (en anglais)" />
          <Choix
            aria-label="Sévérité"
            className="w-auto"
            vide="Toutes les sévérités"
            options={SEVERITES}
            value={f.lire("severite")}
            onChange={(e) => f.changer({ severite: e.target.value })}
          />
          <Choix
            aria-label="CVSS minimal"
            className="w-auto"
            vide="Tous les CVSS"
            options={{ "4": "CVSS ≥ 4", "7": "CVSS ≥ 7", "9": "CVSS ≥ 9" }}
            value={f.lire("cvss_min")}
            onChange={(e) => f.changer({ cvss_min: e.target.value })}
          />
          <Choix
            aria-label="EPSS minimal"
            className="w-auto"
            vide="Tous les EPSS"
            options={{ "0.01": "EPSS ≥ 1 %", "0.1": "EPSS ≥ 10 %", "0.5": "EPSS ≥ 50 %" }}
            value={f.lire("epss_min")}
            onChange={(e) => f.changer({ epss_min: e.target.value })}
          />
          <Choix
            aria-label="Tri"
            className="w-auto"
            options={{ publication: "Plus récentes", cvss: "CVSS décroissant", epss: "EPSS décroissant" }}
            value={f.lire("tri") || "publication"}
            onChange={(e) => f.changer({ tri: e.target.value })}
          />
          <Case label="KEV" checked={!!f.lire("kev")} onChange={(e) => f.changer({ kev: e.target.checked })} />
          <Case
            label="Dans l'inventaire"
            checked={!!f.lire("inventaire")}
            onChange={(e) => f.changer({ inventaire: e.target.checked })}
          />
        </div>
        {error ? (
          <div className="p-4"><Alerte>{error.message}</Alerte></div>
        ) : !data ? (
          <Attente lignes={10} />
        ) : !data.items.length ? (
          <Vide>Aucune CVE ne correspond à ces filtres.</Vide>
        ) : (
          <div className={isPlaceholderData ? "opacity-60" : ""}>
            <Tableau>
              <thead>
                <tr>
                  <th>Identifiant</th>
                  <th>Description</th>
                  <th>Sévérité</th>
                  <th>EPSS</th>
                  <th>Classe T1</th>
                  <th>Publiée</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((c) => (
                  <tr key={c.cve_id}>
                    <td>
                      <LienCve id={c.cve_id} />
                      <div className="mt-1 flex items-center gap-1.5 text-xs text-encre-2">
                        {c.is_kev && <Kev />}
                        {c.actifs > 0 && "dans l'inventaire"}
                      </div>
                    </td>
                    <td className="min-w-48">
                      <p className="line-clamp-2" lang="en">
                        {c.description}
                      </p>
                      {c.cwe_main && (
                        <div className="mt-0.5 line-clamp-1 text-[13px] text-encre-2">
                          {c.cwe_main} {c.cwe_name}
                        </div>
                      )}
                    </td>
                    <td>
                      <Severite valeur={c.cvss3_severity} score={c.cvss3_score} />
                    </td>
                    <td className="tabular-nums">{pourcent(c.epss_score)}</td>
                    <td>{c.classe_t1 ?? "–"}</td>
                    <td className="tabular-nums">{date(c.published)}</td>
                  </tr>
                ))}
              </tbody>
            </Tableau>
            <Pages total={data.total} plafonne={data.plafonne} debut={f.debut} pas={PAS} aller={f.aller} />
          </div>
        )}
      </Carte>
      <FicheCve />
    </>
  );
}
