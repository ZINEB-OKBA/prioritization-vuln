import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import type { ReactNode } from "react";
import { useSearchParams } from "react-router";
import { api } from "@/lib/api";
import { date, nombre, pourcent, SEVERITES } from "@/lib/format";
import type { Faille } from "@/lib/types";
import { FicheFaille } from "./Faille";
import { Alerte, Attente, Etiquette, Fenetre, Kev } from "./ui";

type Detail = {
  cve: null | {
    cve_id: string;
    published: string;
    last_modified: string;
    vuln_status: string;
    description_en: string;
    cvss3_score: number | null;
    cvss3_severity: string | null;
    cvss3_vector: string | null;
    cvss3_source: string | null;
    cvss4_score: number | null;
    epss_score: number | null;
    epss_percentile: number | null;
    epss_date: string | null;
    is_kev: boolean;
    kev_date_added: string | null;
    kev_ransomware: boolean;
    cwe_main: string | null;
    cwe_name: string | null;
    cwe_description: string | null;
    classe_t1: string | null;
    confiance_t1: number | null;
    vue_entrainement: boolean | null;
    model_version: string | null;
  };
  produits: { vendor: string; product: string }[];
  failles: Faille[];
};

const Info = ({ label, children }: { label: string; children: ReactNode }) => (
  <div>
    <dt className="text-[13px] text-encre-2">{label}</dt>
    <dd className="mt-0.5">{children}</dd>
  </div>
);

/** Ouverte par ?cve=… : le lien d'une fiche se partage et le bouton Retour la ferme. */
export function useFicheCve() {
  const [sp, setSp] = useSearchParams();
  return {
    id: sp.get("cve"),
    ouvrir: (id: string) =>
      setSp((p) => {
        p.set("cve", id);
        return p;
      }),
    fermer: () =>
      setSp(
        (p) => {
          p.delete("cve");
          return p;
        },
        { replace: true },
      ),
  };
}

export const LienCve = ({ id }: { id: string }) => {
  const { ouvrir } = useFicheCve();
  return (
    <button
      type="button"
      onClick={() => ouvrir(id)}
      className="font-mono text-[13px] font-medium whitespace-nowrap text-accent hover:underline"
    >
      {id}
    </button>
  );
};

export default function FicheCve() {
  const { id, fermer } = useFicheCve();
  const { data, error } = useQuery({
    queryKey: ["cve", id],
    queryFn: () => api<Detail>(`/priorisation/cves/${encodeURIComponent(id!)}`),
    enabled: !!id,
  });
  const c = data?.cve;
  return (
    <Fenetre
      ouverte={!!id}
      fermer={fermer}
      lateral
      titre={
        <span className="flex items-center gap-2">
          <span className="font-mono">{id}</span> {c?.is_kev && <Kev />}
        </span>
      }
    >
      {error ? (
        <Alerte>{error.message}</Alerte>
      ) : !data ? (
        <Attente />
      ) : (
        <div className="space-y-6">
          {!c && <Alerte ton="info">Cette faille vient d'un avis OSV. Elle n'est pas dans la base NVD locale.</Alerte>}
          {c?.vuln_status === "Rejected" && <Alerte>Cette CVE a été rejetée après sa publication.</Alerte>}
          {c && (
            <>
              <p className="leading-relaxed" lang="en">
                {c.description_en}
              </p>
              <dl className="grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-3">
                <Info label="Sévérité officielle">
                  {c.cvss3_score != null ? (
                    <>
                      <strong>{nombre(c.cvss3_score)}</strong> {SEVERITES[c.cvss3_severity ?? ""]}
                      <div className="text-xs text-encre-2">CVSS v3, {c.cvss3_source === "nvd" ? "NVD" : "éditeur"}</div>
                    </>
                  ) : c.cvss4_score != null ? (
                    `${nombre(c.cvss4_score)} (CVSS v4)`
                  ) : (
                    "Aucun score"
                  )}
                </Info>
                <Info label="Classe prédite (T1)">
                  {c.classe_t1 ? (
                    <>
                      <strong>{c.classe_t1}</strong>
                      <div className="text-xs text-encre-2">
                        confiance {pourcent(c.confiance_t1)}
                        {c.vue_entrainement && ", CVE vue à l'entraînement"}
                      </div>
                    </>
                  ) : (
                    "Pas encore classée"
                  )}
                </Info>
                <Info label="EPSS (30 jours)">
                  <strong>{pourcent(c.epss_score)}</strong>
                  {c.epss_percentile != null && (
                    <div className="text-xs text-encre-2">au-dessus de {pourcent(Math.min(c.epss_percentile, 0.999))} des CVE</div>
                  )}
                </Info>
                <Info label="CISA KEV">
                  {c.is_kev ? (
                    <>
                      Depuis le {date(c.kev_date_added)}
                      {c.kev_ransomware && <div className="text-xs text-act-texte">Utilisée par des rançongiciels</div>}
                    </>
                  ) : (
                    "Absente"
                  )}
                </Info>
                <Info label="Publiée le">{date(c.published)}</Info>
                <Info label="Modifiée le">{date(c.last_modified)}</Info>
              </dl>
              {c.cwe_main && (
                <div className="rounded-lg bg-creux p-4">
                  <a
                    href={`https://cwe.mitre.org/data/definitions/${c.cwe_main.slice(4)}.html`}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1.5 font-medium hover:underline"
                  >
                    {c.cwe_main} {c.cwe_name} <ExternalLink className="size-3.5" />
                  </a>
                  <p className="mt-1 text-[13px] text-encre-2" lang="en">
                    {c.cwe_description}
                  </p>
                </div>
              )}
              {data.produits.length > 0 && (
                <div>
                  <h3 className="mb-2 font-semibold">Produits concernés</h3>
                  <div className="flex flex-wrap gap-1.5">
                    {data.produits.slice(0, 20).map((p) => (
                      <Etiquette key={`${p.vendor}:${p.product}`}>
                        {p.vendor} {p.product}
                      </Etiquette>
                    ))}
                    {data.produits.length > 20 && <Etiquette>et d'autres</Etiquette>}
                  </div>
                </div>
              )}
            </>
          )}
          <div>
            <h3 className="mb-2 font-semibold">Dans l'inventaire</h3>
            {data.failles.length ? (
              <div className="space-y-3">
                {data.failles.map((f) => (
                  <FicheFaille key={f.id} faille={f} />
                ))}
              </div>
            ) : (
              <p className="text-encre-2">Aucun actif n'est concerné.</p>
            )}
          </div>
          {c && (
            <a
              href={`https://nvd.nist.gov/vuln/detail/${c.cve_id}`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 text-accent hover:underline"
            >
              Voir la fiche officielle du NVD <ExternalLink className="size-3.5" />
            </a>
          )}
        </div>
      )}
    </Fenetre>
  );
}
