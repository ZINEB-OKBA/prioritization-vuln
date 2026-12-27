import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Pencil, Radar, Trash2, Upload } from "lucide-react";
import { type FormEvent, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import FicheCve, { LienCve } from "@/components/FicheCve";
import FormulaireActif from "@/components/FormulaireActif";
import {
  Alerte, Attente, Bouton, Carte, Choix, EnTete, Etiquette, Fenetre, Kev, PastilleDecision, Saisie, Tableau, TitreCarte, Vide,
} from "@/components/ui";
import { api } from "@/lib/api";
import { CRITICITES, dateHeure, ENVIRONNEMENTS, EXPOSITIONS, nombre, pluriel } from "@/lib/format";
import { useSession } from "@/lib/session";
import type { Actif as TActif, Faille, Page } from "@/lib/types";

type Composant = { id: number; ecosystem: string; name: string; version: string; failles: number; kev: number; score_max: number | null };
const ECOSYSTEMES = Object.fromEntries(
  ["pypi", "npm", "maven", "golang", "nuget", "composer", "gem", "cargo", "hex", "pub"].map((e) => [e, e]),
);

export default function Actif() {
  const { id = "" } = useParams();
  const { peut } = useSession();
  const aller = useNavigate();
  const cache = useQueryClient();
  const fichier = useRef<HTMLInputElement>(null);
  const [edition, setEdition] = useState(false);
  const [suppression, setSuppression] = useState(false);
  const base = `/inventaire/assets/${id}`;
  const actif = useQuery({ queryKey: ["actif", id], queryFn: () => api<TActif & { components: Composant[] }>(base) });
  const failles = useQuery({
    queryKey: ["failles", "actif", id],
    queryFn: () => api<Page<Faille>>(`/priorisation/findings?asset=${encodeURIComponent(id)}&limit=10`),
  });

  const rafraichir = () => cache.invalidateQueries();
  const analyse = useMutation({
    mutationFn: async () => {
      const r = await api<{ findings: number }>(`/inventaire/match?asset=${encodeURIComponent(id)}`, "POST");
      if (r.findings) await api("/priorisation/refresh", "POST");
      return r;
    },
    onSuccess: rafraichir,
  });
  const sbom = useMutation({
    mutationFn: (f: File) => {
      const corps = new FormData();
      corps.append("fichier", f);
      return api<{ composants: number }>(`${base}/sbom`, "POST", corps);
    },
    onSuccess: async () => {
      await rafraichir();
      analyse.mutate();
    },
  });
  const ajout = useMutation({
    mutationFn: (c: Record<string, unknown>) => api(`${base}/components`, "POST", c),
    onSuccess: rafraichir,
  });
  const retrait = useMutation({
    mutationFn: (c: number) => api(`/inventaire/components/${c}`, "DELETE"),
    onSuccess: rafraichir,
  });
  const supprimer = useMutation({
    mutationFn: () => api(base, "DELETE"),
    onSuccess: async () => {
      aller("/actifs");
      await rafraichir();
    },
  });

  if (actif.error) return <Alerte>{actif.error.message}</Alerte>;
  if (!actif.data) return <Attente lignes={8} />;
  const a = actif.data;
  const erreur = analyse.error ?? sbom.error ?? ajout.error ?? retrait.error;

  function ajouter(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    ajout.mutate(Object.fromEntries(new FormData(form)), { onSuccess: () => form.reset() });
  }

  return (
    <>
      <Link to="/actifs" className="mb-3 inline-flex items-center gap-1.5 text-encre-2 hover:text-encre">
        <ArrowLeft className="size-4" /> Actifs
      </Link>
      <EnTete
        titre={a.name}
        note={
          <span className="flex flex-wrap items-center gap-1.5">
            {a.asset_type && <Etiquette>{a.asset_type}</Etiquette>}
            <Etiquette>Criticité {CRITICITES[a.criticality].toLowerCase()}</Etiquette>
            <Etiquette>Exposition : {EXPOSITIONS[a.exposure]}</Etiquette>
            <Etiquette>{ENVIRONNEMENTS[a.environment]}</Etiquette>
            {a.owner && <Etiquette>{a.owner}</Etiquette>}
          </span>
        }
      >
        {peut("analyste") && (
          <>
            <Bouton variante="contour" onClick={() => setEdition(true)}>
              <Pencil /> Modifier
            </Bouton>
            <Bouton variante="contour" onClick={() => setSuppression(true)}>
              <Trash2 /> Supprimer
            </Bouton>
            <Bouton onClick={() => analyse.mutate()} occupe={analyse.isPending} disabled={!a.components.length}>
              <Radar /> Rechercher les failles
            </Bouton>
          </>
        )}
      </EnTete>
      <div className="mb-4 space-y-2 empty:hidden">
        {erreur && <Alerte>{erreur.message}</Alerte>}
        {sbom.data && <Alerte ton="info">SBOM importé : {pluriel(sbom.data.composants, "composant")}.</Alerte>}
        {analyse.data && (
          <Alerte ton="info">{pluriel(analyse.data.findings, "correspondance trouvée", "correspondances trouvées")}.</Alerte>
        )}
      </div>

      <div className="space-y-4">
        <Carte>
          <TitreCarte
            action={
              <Link to={`/priorites?asset=${id}`} className="whitespace-nowrap text-accent hover:underline">
                Tout voir
              </Link>
            }
          >
            Failles les plus urgentes
          </TitreCarte>
          {failles.error ? (
            <div className="p-4"><Alerte>{failles.error.message}</Alerte></div>
          ) : !failles.data ? (
            <Attente />
          ) : !failles.data.items.length ? (
            <Vide>Aucune faille ouverte connue.</Vide>
          ) : (
            <Tableau>
              <thead>
                <tr>
                  <th>Score</th>
                  <th>Décision</th>
                  <th>Vulnérabilité</th>
                  <th>Composant</th>
                  <th>Correctif</th>
                </tr>
              </thead>
              <tbody>
                {failles.data.items.map((f) => (
                  <tr key={f.id}>
                    <td className="font-semibold tabular-nums">{nombre(f.score)}</td>
                    <td>
                      <PastilleDecision decision={f.decision} />
                    </td>
                    <td>
                      <span className="flex items-center gap-2">
                        <LienCve id={f.vuln_key} /> {f.is_kev && <Kev />}
                      </span>
                    </td>
                    <td>
                      {f.component} <span className="font-mono text-[13px]">{f.version}</span>
                    </td>
                    <td className="font-mono text-[13px]">{f.fixed_version ?? "Aucun"}</td>
                  </tr>
                ))}
              </tbody>
            </Tableau>
          )}
        </Carte>

        <Carte>
          <TitreCarte
            note={a.sbom_imported_at ? `SBOM importé le ${dateHeure(a.sbom_imported_at)}` : "Aucun SBOM importé"}
            action={
              peut("analyste") && (
                <>
                  <input
                    ref={fichier}
                    type="file"
                    accept=".json,application/json"
                    hidden
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) sbom.mutate(f);
                      e.target.value = "";
                    }}
                  />
                  <Bouton variante="contour" occupe={sbom.isPending} onClick={() => fichier.current?.click()}>
                    <Upload /> Importer un SBOM CycloneDX
                  </Bouton>
                </>
              )
            }
          >
            Composants
          </TitreCarte>
          {peut("analyste") && (
            <form onSubmit={ajouter} className="flex flex-wrap gap-2 px-4 pb-4">
              <Choix name="ecosystem" aria-label="Écosystème" options={ECOSYSTEMES} className="w-32" />
              <Saisie name="name" aria-label="Nom du composant" placeholder="django, ou groupe:artefact pour maven" required className="min-w-52 flex-1" />
              <Saisie name="version" aria-label="Version" placeholder="4.2.0" required className="w-32" />
              <Bouton type="submit" variante="contour" occupe={ajout.isPending}>
                Ajouter
              </Bouton>
            </form>
          )}
          {a.components.length ? (
            <Tableau>
              <thead>
                <tr>
                  <th>Composant</th>
                  <th>Version</th>
                  <th>Écosystème</th>
                  <th>Failles ouvertes</th>
                  <th>Score maximal</th>
                  {peut("analyste") && <th aria-label="Actions" />}
                </tr>
              </thead>
              <tbody>
                {a.components.map((c) => (
                  <tr key={c.id}>
                    <td className="font-medium">{c.name}</td>
                    <td className="font-mono text-[13px]">{c.version}</td>
                    <td className="text-encre-2">{c.ecosystem}</td>
                    <td className="tabular-nums">
                      {c.failles} {c.kev > 0 && <span className="text-act-texte">dont {c.kev} dans KEV</span>}
                    </td>
                    <td className="tabular-nums">{nombre(c.score_max)}</td>
                    {peut("analyste") && (
                      <td className="text-right">
                        <Bouton
                          variante="discret"
                          taille="petit"
                          aria-label={`Retirer ${c.name}`}
                          disabled={retrait.isPending}
                          onClick={() => retrait.mutate(c.id)}
                        >
                          <Trash2 />
                        </Bouton>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </Tableau>
          ) : (
            <Vide>Ajoute un composant ou importe un SBOM pour rechercher des failles.</Vide>
          )}
        </Carte>
      </div>

      <FormulaireActif key={String(edition)} actif={a} ouverte={edition} fermer={() => setEdition(false)} />
      <Fenetre ouverte={suppression} fermer={() => setSuppression(false)} titre={`Supprimer ${a.name} ?`}>
        <p>
          Ses {pluriel(a.components.length, "composant")} et toutes ses failles seront supprimés, avec leur statut de
          traitement. Cette action est définitive.
        </p>
        {supprimer.error && <Alerte>{supprimer.error.message}</Alerte>}
        <div className="mt-5 flex justify-end gap-2">
          <Bouton variante="contour" onClick={() => setSuppression(false)}>
            Annuler
          </Bouton>
          <Bouton variante="danger" occupe={supprimer.isPending} onClick={() => supprimer.mutate()}>
            Supprimer l'actif
          </Bouton>
        </div>
      </Fenetre>
      <FicheCve />
    </>
  );
}
