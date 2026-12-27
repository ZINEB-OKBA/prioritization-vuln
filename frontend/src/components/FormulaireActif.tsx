import { useMutation, useQueryClient } from "@tanstack/react-query";
import type { FormEvent } from "react";
import { api } from "@/lib/api";
import { CRITICITES, ENVIRONNEMENTS, EXPOSITIONS } from "@/lib/format";
import type { Actif } from "@/lib/types";
import { Alerte, Bouton, Champ, Choix, Fenetre, Saisie } from "./ui";

export default function FormulaireActif({
  actif,
  ouverte,
  fermer,
  enregistre,
}: {
  actif?: Actif;
  ouverte: boolean;
  fermer: () => void;
  enregistre?: (a: Actif) => void;
}) {
  const cache = useQueryClient();
  const m = useMutation({
    mutationFn: (corps: Record<string, unknown>) =>
      actif
        ? api<Actif>(`/inventaire/assets/${actif.asset_id}`, "PATCH", corps)
        : api<Actif>("/inventaire/assets", "POST", corps),
    onSuccess: async (a) => {
      await cache.invalidateQueries();
      fermer();
      enregistre?.(a);
    },
  });
  function valider(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const v = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
    m.mutate({ ...v, owner: v.owner || null, asset_type: v.asset_type || null });
  }
  return (
    <Fenetre
      ouverte={ouverte}
      fermer={fermer}
      titre={actif ? "Modifier l'actif" : "Ajouter un actif"}
      description={actif ? "La criticité et l'exposition comptent au prochain calcul des priorités." : undefined}
    >
      <form onSubmit={valider} className="space-y-4">
        <Champ label="Nom">
          <Saisie name="name" defaultValue={actif?.name} required minLength={2} placeholder="Portail client" />
        </Champ>
        <Champ label="Type">
          <Saisie name="asset_type" defaultValue={actif?.asset_type ?? ""} placeholder="Application web (Django)" />
        </Champ>
        <div className="grid gap-4 sm:grid-cols-2">
          <Champ label="Criticité métier">
            <Choix name="criticality" options={CRITICITES} defaultValue={actif?.criticality ?? "medium"} />
          </Champ>
          <Champ label="Exposition">
            <Choix name="exposure" options={EXPOSITIONS} defaultValue={actif?.exposure ?? "internal"} />
          </Champ>
          <Champ label="Environnement">
            <Choix name="environment" options={ENVIRONNEMENTS} defaultValue={actif?.environment ?? "production"} />
          </Champ>
          <Champ label="Responsable">
            <Saisie name="owner" defaultValue={actif?.owner ?? ""} placeholder="Équipe plateforme" />
          </Champ>
        </div>
        {m.error && <Alerte>{m.error.message}</Alerte>}
        <div className="flex justify-end gap-2">
          <Bouton variante="contour" onClick={fermer}>
            Annuler
          </Bouton>
          <Bouton type="submit" occupe={m.isPending}>
            Enregistrer
          </Bouton>
        </div>
      </form>
    </Fenetre>
  );
}
