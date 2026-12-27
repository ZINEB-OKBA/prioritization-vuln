import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
import FormulaireActif from "@/components/FormulaireActif";
import { Alerte, Attente, Bouton, Carte, EnTete, Tableau, Vide } from "@/components/ui";
import { api } from "@/lib/api";
import { CRITICITES, ENVIRONNEMENTS, EXPOSITIONS, nombre } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { Actif } from "@/lib/types";

export default function Actifs() {
  const { peut } = useSession();
  const aller = useNavigate();
  const [ajout, setAjout] = useState(false);
  const cache = useQueryClient();
  const demo = useMutation({
    mutationFn: () => api("/inventaire/import", "POST"),
    onSuccess: () => cache.invalidateQueries(),
  });
  const { data, error } = useQuery({ queryKey: ["actifs"], queryFn: () => api<Actif[]>("/inventaire/assets") });
  return (
    <>
      <EnTete titre="Actifs" note="Applications et services de l'organisation, avec leurs composants logiciels.">
        {peut("analyste") && (
          <Bouton onClick={() => setAjout(true)}>
            <Plus /> Ajouter un actif
          </Bouton>
        )}
      </EnTete>
      <Carte>
        {error ? (
          <div className="p-4"><Alerte>{error.message}</Alerte></div>
        ) : !data ? (
          <Attente />
        ) : !data.length ? (
          <>
            <Vide>Aucun actif. Ajoute une application, puis ses composants ou son SBOM.</Vide>
            {peut("analyste") && (
              <div className="flex flex-col items-center gap-3 px-4 pb-6">
                <Bouton variante="contour" occupe={demo.isPending} onClick={() => demo.mutate()}>
                  Charger les actifs de démonstration
                </Bouton>
                {demo.error && <Alerte>{demo.error.message}</Alerte>}
              </div>
            )}
          </>
        ) : (
          <Tableau>
            <thead>
              <tr>
                <th>Actif</th>
                <th>Criticité</th>
                <th>Exposition</th>
                <th>Environnement</th>
                <th>Composants</th>
                <th>Failles ouvertes</th>
                <th>À corriger maintenant</th>
                <th>Score maximal</th>
              </tr>
            </thead>
            <tbody>
              {data.map((a) => (
                <tr key={a.asset_id}>
                  <td className="min-w-44">
                    <Link to={`/actifs/${a.asset_id}`} className="font-medium text-accent hover:underline">
                      {a.name}
                    </Link>
                    <div className="text-[13px] text-encre-2">{a.asset_type}</div>
                  </td>
                  <td>{CRITICITES[a.criticality]}</td>
                  <td>{EXPOSITIONS[a.exposure]}</td>
                  <td>{ENVIRONNEMENTS[a.environment]}</td>
                  <td className="tabular-nums">{a.composants}</td>
                  <td className="tabular-nums">{a.failles}</td>
                  <td className={a.act ? "font-semibold text-act-texte tabular-nums" : "tabular-nums"}>{a.act}</td>
                  <td className="tabular-nums">{nombre(a.score_max)}</td>
                </tr>
              ))}
            </tbody>
          </Tableau>
        )}
      </Carte>
      <FormulaireActif ouverte={ajout} fermer={() => setAjout(false)} enregistre={(a) => aller(`/actifs/${a.asset_id}`)} />
    </>
  );
}
