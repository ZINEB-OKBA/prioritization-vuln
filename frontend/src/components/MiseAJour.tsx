/** Enchaîne collecte, correspondances, classification et calcul des priorités. */
import { useQueryClient } from "@tanstack/react-query";
import { Check, Circle, LoaderCircle, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { api, ErreurApi } from "@/lib/api";
import { useSession } from "@/lib/session";
import { Alerte, Bouton, Fenetre } from "./ui";

type Runs = { en_cours: boolean; items: { id: number; source: string; status: string; message: string | null }[] };
type Ia = { t1: { disponible: boolean }; tache: { nom: string | null; statut: string; erreur?: string } };

const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

const ETAPES: { nom: string; faire: (actif: () => boolean) => Promise<unknown> }[] = [
  {
    nom: "Télécharger NVD, EPSS, KEV et CWE, puis mettre la base à jour",
    faire: async (actif) => {
      await api("/ingestion/sync", "POST").catch((e) => {
        if (!(e instanceof ErreurApi && e.statut === 409)) throw e; // déjà en cours : on attend sa fin
      });
      let r: Runs;
      do {
        await pause(3000);
        r = await api<Runs>("/ingestion/runs?limit=10");
      } while (r.en_cours && actif());
      const dernier = r.items.find((i) => i.source.startsWith("sync"));
      if (dernier?.status === "failed") throw new Error(dernier.message ?? "La collecte a échoué.");
    },
  },
  { nom: "Chercher les vulnérabilités des composants (OSV.dev)", faire: () => api("/inventaire/match", "POST") },
  {
    nom: "Classer les nouvelles CVE avec le modèle T1 (s'il est entraîné)",
    faire: async (actif) => {
      let e = await api<Ia>("/ia/status");
      if (!e.t1.disponible) return; // installation neuve : pas encore de modèle
      await api("/ia/classify", "POST");
      do {
        await pause(2000);
        e = await api<Ia>("/ia/status");
      } while (e.tache.statut === "en_cours" && actif());
      if (e.tache.statut === "echec") throw new Error(e.tache.erreur ?? "La classification a échoué.");
    },
  },
  { nom: "Recalculer les priorités", faire: () => api("/priorisation/refresh", "POST") },
];

export default function MiseAJour() {
  const { peut } = useSession();
  const cache = useQueryClient();
  const [etape, setEtape] = useState<number | null>(null);
  const [ouvert, setOuvert] = useState(false);
  const [erreur, setErreur] = useState<string | null>(null);
  const monte = useRef(true);
  useEffect(() => {
    monte.current = true;
    return () => {
      monte.current = false;
    };
  }, []);
  if (!peut("analyste")) return null;

  const enCours = etape !== null && etape < ETAPES.length && !erreur;

  async function lancer(debut: number) {
    setErreur(null);
    setOuvert(true);
    try {
      for (let i = debut; i < ETAPES.length; i++) {
        if (!monte.current) return;
        setEtape(i);
        await ETAPES[i].faire(() => monte.current);
      }
      setEtape(ETAPES.length);
      await cache.invalidateQueries();
    } catch (e) {
      setErreur((e as Error).message);
    }
  }

  return (
    <>
      <Bouton onClick={() => (enCours ? setOuvert(true) : lancer(0))}>
        <RefreshCw className={enCours ? "animate-spin" : ""} />
        {enCours ? "Mise à jour en cours" : "Mettre à jour"}
      </Bouton>
      <Fenetre
        ouverte={ouvert}
        fermer={() => setOuvert(false)}
        titre="Mise à jour des données"
        description="Tu peux fermer cette fenêtre, mais reste sur cette page jusqu'à la fin."
      >
        <ol className="space-y-3">
          {ETAPES.map((e, i) => (
            <li key={e.nom} className={`flex gap-3 ${etape !== null && i > etape ? "text-encre-2" : ""}`}>
              {etape !== null && i < etape ? (
                <Check className="mt-0.5 size-4 shrink-0 text-accent" />
              ) : i === etape && !erreur ? (
                <LoaderCircle className="mt-0.5 size-4 shrink-0 animate-spin" />
              ) : (
                <Circle className="mt-0.5 size-4 shrink-0" />
              )}
              {e.nom}
            </li>
          ))}
        </ol>
        {erreur && (
          <div className="mt-4 space-y-3">
            <Alerte>{erreur}</Alerte>
            <div className="flex gap-2">
              <Bouton onClick={() => lancer(etape ?? 0)}>Réessayer cette étape</Bouton>
              {etape !== null && etape < ETAPES.length - 1 && (
                <Bouton variante="contour" onClick={() => lancer(etape + 1)}>
                  Passer à la suivante
                </Bouton>
              )}
            </div>
          </div>
        )}
        {etape === ETAPES.length && <p className="mt-4 font-medium">Les données sont à jour.</p>}
      </Fenetre>
    </>
  );
}
