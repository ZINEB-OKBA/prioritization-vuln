import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { type FormEvent, useState } from "react";
import { useFiltres } from "@/components/Filtres";
import {
  Alerte, Attente, Bouton, Carte, Champ, Choix, cn, EnTete, Fenetre, Pages, Saisie, Tableau, TitreCarte,
} from "@/components/ui";
import { api, params, type Role } from "@/lib/api";
import { dateHeure, nombre, ROLES } from "@/lib/format";
import { useSession } from "@/lib/session";

const ONGLETS = { comptes: "Comptes", scoring: "Règles de scoring", journal: "Journal", services: "Services" };

export default function Administration() {
  const f = useFiltres();
  const onglet = (f.lire("onglet") || "comptes") as keyof typeof ONGLETS;
  return (
    <>
      <EnTete titre="Administration" />
      <div className="mb-4 flex gap-1 overflow-x-auto overflow-y-hidden border-b border-bord" role="tablist">
        {Object.entries(ONGLETS).map(([v, l]) => (
          <button
            key={v}
            type="button"
            role="tab"
            aria-selected={onglet === v}
            onClick={() => f.changer({ onglet: v })}
            className={cn(
              "-mb-px border-b-2 px-3 py-2 whitespace-nowrap",
              onglet === v ? "border-accent font-semibold" : "border-transparent text-encre-2 hover:text-encre",
            )}
          >
            {l}
          </button>
        ))}
      </div>
      {onglet === "comptes" && <Comptes />}
      {onglet === "scoring" && <Scoring />}
      {onglet === "journal" && <Journal />}
      {onglet === "services" && <Services />}
    </>
  );
}

type Compte = { username: string; role: Role; is_active: boolean; last_login_at: string | null };

function Comptes() {
  const cache = useQueryClient();
  const { session } = useSession();
  const [ajout, setAjout] = useState(false);
  const [mdp, setMdp] = useState<string | null>(null);
  const { data, error } = useQuery({ queryKey: ["comptes"], queryFn: () => api<Compte[]>("/auth/users") });
  const rafraichir = () => cache.invalidateQueries({ queryKey: ["comptes"] });
  const modifier = useMutation({
    mutationFn: ({ nom, ...corps }: { nom: string; role?: string; is_active?: boolean; password?: string }) =>
      api(`/auth/users/${encodeURIComponent(nom)}`, "PATCH", corps),
    onSuccess: () => {
      setMdp(null);
      rafraichir();
    },
  });
  const creer = useMutation({
    mutationFn: (corps: unknown) => api("/auth/users", "POST", corps),
    onSuccess: () => {
      setAjout(false);
      rafraichir();
    },
  });
  const formulaire = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    return Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
  };
  return (
    <Carte>
      <TitreCarte
        note="Lecteur : consulter. Analyste : gérer les actifs et les failles. Administrateur : tout, dont cette page."
        action={
          <Bouton onClick={() => setAjout(true)}>
            <Plus /> Créer un compte
          </Bouton>
        }
      >
        Comptes
      </TitreCarte>
      {(error || (modifier.error && !mdp)) && (
        <div className="px-4 pb-3"><Alerte>{(error ?? modifier.error)?.message}</Alerte></div>
      )}
      {!data ? (
        <Attente lignes={3} />
      ) : (
        <Tableau>
          <thead>
            <tr>
              <th>Nom</th>
              <th>Rôle</th>
              <th>État</th>
              <th>Dernière connexion</th>
              <th aria-label="Actions" />
            </tr>
          </thead>
          <tbody>
            {data.map((u) => (
              <tr key={u.username}>
                <td className="font-medium">
                  {u.username} {u.username === session?.user && <span className="font-normal text-encre-2">(toi)</span>}
                </td>
                <td>
                  <Choix
                    aria-label={`Rôle de ${u.username}`}
                    className="w-40"
                    options={ROLES}
                    value={u.role}
                    disabled={modifier.isPending}
                    onChange={(e) => modifier.mutate({ nom: u.username, role: e.target.value })}
                  />
                </td>
                <td>{u.is_active ? "Actif" : <span className="text-encre-2">Désactivé</span>}</td>
                <td>{dateHeure(u.last_login_at)}</td>
                <td className="text-right whitespace-nowrap">
                  <Bouton variante="discret" taille="petit" onClick={() => { modifier.reset(); setMdp(u.username); }}>
                    Mot de passe
                  </Bouton>
                  <Bouton
                    variante="discret"
                    taille="petit"
                    disabled={modifier.isPending || u.username === session?.user}
                    onClick={() => modifier.mutate({ nom: u.username, is_active: !u.is_active })}
                  >
                    {u.is_active ? "Désactiver" : "Réactiver"}
                  </Bouton>
                </td>
              </tr>
            ))}
          </tbody>
        </Tableau>
      )}
      <Fenetre ouverte={ajout} fermer={() => setAjout(false)} titre="Créer un compte">
        <form className="space-y-4" onSubmit={(e) => creer.mutate(formulaire(e))}>
          <Champ label="Nom d'utilisateur">
            <Saisie name="username" required minLength={3} autoComplete="off" />
          </Champ>
          <Champ label="Rôle">
            <Choix name="role" options={ROLES} defaultValue="lecteur" />
          </Champ>
          <Champ label="Mot de passe" aide="12 caractères minimum">
            <Saisie name="password" type="password" required minLength={12} autoComplete="new-password" />
          </Champ>
          {creer.error && <Alerte>{creer.error.message}</Alerte>}
          <Bouton type="submit" occupe={creer.isPending}>
            Créer le compte
          </Bouton>
        </form>
      </Fenetre>
      <Fenetre
        ouverte={!!mdp}
        fermer={() => setMdp(null)}
        titre={`Mot de passe de ${mdp}`}
        description="Ses sessions ouvertes seront fermées."
      >
        <form className="space-y-4" onSubmit={(e) => modifier.mutate({ nom: mdp!, password: formulaire(e).password })}>
          <Champ label="Nouveau mot de passe" aide="12 caractères minimum">
            <Saisie name="password" type="password" required minLength={12} autoComplete="new-password" />
          </Champ>
          {modifier.error && <Alerte>{modifier.error.message}</Alerte>}
          <Bouton type="submit" occupe={modifier.isPending}>
            Changer le mot de passe
          </Bouton>
        </form>
      </Fenetre>
    </Carte>
  );
}

type Reglages = {
  weights: Record<string, number>;
  poc_epss_percentile: number;
  attend_epss_percentile: number;
  total_if_cvss_at_least: number;
};
type Config = { version: number; reglages: Reglages; historique: { version: number; author: string; created_at: string }[] };
const POIDS: Record<string, string> = {
  cvss: "Gravité (CVSS)",
  epss: "Exploitation probable (EPSS)",
  kev: "Exploitation avérée (KEV)",
  criticality: "Criticité de l'actif",
  exposure: "Exposition de l'actif",
};

function Scoring() {
  const { data, error } = useQuery({ queryKey: ["scoring"], queryFn: () => api<Config>("/scoring/config") });
  if (error) return <Alerte>{error.message}</Alerte>;
  if (!data) return <Attente />;
  return <FormulaireScoring key={data.version} config={data} />;
}

function FormulaireScoring({ config }: { config: Config }) {
  const cache = useQueryClient();
  const r = config.reglages;
  const [poids, setPoids] = useState(() =>
    Object.fromEntries(Object.entries(r.weights).map(([k, v]) => [k, Math.round(v * 1000) / 10])),
  );
  const [seuils, setSeuils] = useState({
    poc: Math.round(r.poc_epss_percentile * 1000) / 10,
    attend: Math.round(r.attend_epss_percentile * 1000) / 10,
    cvss: r.total_if_cvss_at_least,
  });
  const total = Math.round(Object.values(poids).reduce((a, b) => a + b, 0) * 10) / 10;
  const m = useMutation({
    mutationFn: async () => {
      await api("/scoring/config", "PUT", {
        weights: Object.fromEntries(Object.entries(poids).map(([k, v]) => [k, v / 100])),
        poc_epss_percentile: seuils.poc / 100,
        attend_epss_percentile: seuils.attend / 100,
        total_if_cvss_at_least: seuils.cvss,
      });
      await api("/priorisation/refresh", "POST");
    },
    onSettled: () => cache.invalidateQueries(),
  });
  const champ = (cle: keyof typeof seuils, label: string, aide: string, max: number) => (
    <Champ label={label} aide={aide}>
      <Saisie
        type="number" min={0} max={max} step={0.1} required className="w-28"
        value={seuils[cle]} onChange={(e) => setSeuils({ ...seuils, [cle]: Number(e.target.value) })}
      />
    </Champ>
  );
  return (
    <form
      className="grid items-start gap-4 lg:grid-cols-2"
      onSubmit={(e) => {
        e.preventDefault();
        m.mutate();
      }}
    >
      <Carte>
        <TitreCarte note="Le score sur 100 classe les failles à l'intérieur d'une même décision.">Poids des critères</TitreCarte>
        <div className="space-y-3 px-4 pb-4">
          {Object.entries(POIDS).map(([k, l]) => (
            <label key={k} className="flex items-center justify-between gap-3">
              {l}
              <span className="flex items-center gap-1.5">
                <Saisie
                  type="number" min={0} max={100} step={0.5} required className="w-24 text-right"
                  value={poids[k]} onChange={(e) => setPoids({ ...poids, [k]: Number(e.target.value) })}
                />
                %
              </span>
            </label>
          ))}
          <div className={cn("flex justify-between border-t border-bord pt-3 font-semibold", total !== 100 && "text-act-texte")}>
            Total <span className="tabular-nums">{nombre(total)} %</span>
          </div>
          {total !== 100 && <p className="text-[13px] text-act-texte">Le total doit faire 100 %.</p>}
        </div>
      </Carte>
      <Carte>
        <TitreCarte note="Ils déterminent la décision : Agir, Surveiller de près, Planifier ou Suivre.">Seuils</TitreCarte>
        <div className="space-y-4 px-4 pb-4">
          {champ("poc", "Exploitation probable à partir du rang EPSS (%)", "90 signifie : dans les 10 % de CVE les plus susceptibles d'être exploitées.", 100)}
          {champ("attend", "« Surveiller de près » à partir du rang EPSS (%)", "S'applique aux actifs exposés à Internet ou internes.", 100)}
          {champ("cvss", "Impact technique total à partir du CVSS", "Utilisé quand la CISA n'a pas évalué l'impact.", 10)}
        </div>
      </Carte>
      <div className="space-y-3 lg:col-span-2">
        {m.error && <Alerte>{m.error.message}</Alerte>}
        <div className="flex flex-wrap items-center gap-3">
          <Bouton type="submit" occupe={m.isPending} disabled={total !== 100}>
            Enregistrer et recalculer
          </Bouton>
          <span className="text-encre-2">
            Version {config.version} active
            {config.historique[0]?.version === config.version &&
              `, enregistrée par ${config.historique[0].author} le ${dateHeure(config.historique[0].created_at)}`}
          </span>
        </div>
      </div>
    </form>
  );
}

type Entree = { id: number; at: string; username: string | null; service: string; action: string; target: string | null; detail: unknown };

function Journal() {
  const f = useFiltres();
  const q = params({ action: f.lire("action"), limit: 50, offset: f.debut });
  const { data, error } = useQuery({
    queryKey: ["journal", q],
    queryFn: () => api<{ total: number; items: Entree[]; actions: string[] }>(`/auth/audit${q}`),
    placeholderData: (p) => p,
  });
  if (error) return <Alerte>{error.message}</Alerte>;
  if (!data) return <Attente />;
  return (
    <Carte>
      <div className="p-3">
        <Choix
          aria-label="Action" className="w-auto" vide="Toutes les actions"
          options={Object.fromEntries(data.actions.map((a) => [a, a.replaceAll("_", " ")]))}
          value={f.lire("action")} onChange={(e) => f.changer({ action: e.target.value })}
        />
      </div>
      <Tableau>
        <thead>
          <tr>
            <th>Date</th>
            <th>Compte</th>
            <th>Action</th>
            <th>Cible</th>
            <th>Détail</th>
          </tr>
        </thead>
        <tbody>
          {data.items.map((e) => (
            <tr key={e.id}>
              <td className="whitespace-nowrap tabular-nums">{dateHeure(e.at)}</td>
              <td>{e.username}</td>
              <td>{e.action.replaceAll("_", " ")}</td>
              <td className="break-all">{e.target ?? "–"}</td>
              <td className="font-mono text-xs break-all text-encre-2">{e.detail ? JSON.stringify(e.detail) : ""}</td>
            </tr>
          ))}
        </tbody>
      </Tableau>
      <Pages total={data.total} debut={f.debut} pas={50} aller={f.aller} />
    </Carte>
  );
}

type Sante = { status: string; temps_reponse_ms: Record<string, { mediane: number; max: number; n: number }> };
type Ia = {
  llm: { modele: string; disponible: boolean };
  t1: { disponible: boolean; classees: number };
  rag: { modele: string; documents: Record<string, number> };
  tache: { nom: string | null; statut: string; duree_s?: number; erreur?: string };
};
const SERVICES = ["auth", "ingestion", "inventaire", "scoring", "priorisation", "ia"];

function Services() {
  const cache = useQueryClient();
  const sante = useQueries({
    queries: SERVICES.map((s) => ({ queryKey: ["sante", s], queryFn: () => api<Sante>(`/${s}/health`), refetchInterval: 15_000 })),
  });
  const ia = useQuery({
    queryKey: ["ia", "status"],
    queryFn: () => api<Ia>("/ia/status"),
    refetchInterval: (q) => (q.state.data?.tache.statut === "en_cours" ? 2000 : 15_000),
  });
  const runs = useQuery({
    queryKey: ["runs"],
    queryFn: () =>
      api<{ items: { id: number; source: string; status: string; started_at: string; message: string | null }[] }>("/ingestion/runs?limit=10"),
  });
  const tache = useMutation({
    mutationFn: (chemin: string) => api(chemin, "POST"),
    onSettled: () => cache.invalidateQueries({ queryKey: ["ia", "status"] }),
  });
  const occupe = ia.data?.tache.statut === "en_cours";
  return (
    <div className="space-y-4">
      <Carte>
        <TitreCarte note="Actualisé toutes les 15 secondes">État des services</TitreCarte>
        <Tableau>
          <thead>
            <tr>
              <th>Service</th>
              <th>État</th>
              <th>Route la plus lente (médiane)</th>
              <th>Documentation</th>
            </tr>
          </thead>
          <tbody>
            {SERVICES.map((s, i) => {
              const { data, error } = sante[i];
              const lente = Object.entries(data?.temps_reponse_ms ?? {}).sort((a, b) => b[1].mediane - a[1].mediane)[0];
              return (
                <tr key={s}>
                  <td className="font-medium">{s}</td>
                  <td className={error ? "font-semibold text-act-texte" : ""}>
                    {error ? "Ne répond pas" : data ? "En service" : "Vérification…"}
                  </td>
                  <td>
                    {lente ? (
                      <>
                        <span className="font-mono text-[13px]">{lente[0]}</span>{" "}
                        <span className="text-encre-2 tabular-nums">{nombre(lente[1].mediane)} ms</span>
                      </>
                    ) : (
                      "–"
                    )}
                  </td>
                  <td>
                    <a href={`/${s}/docs`} target="_blank" rel="noreferrer" className="text-accent hover:underline">
                      API {s}
                    </a>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </Tableau>
      </Carte>
      {ia.data && (
        <Carte>
          <TitreCarte
            action={
              <div className="flex flex-wrap justify-end gap-2">
                <Bouton variante="contour" disabled={occupe} onClick={() => tache.mutate("/ia/classify")}>
                  Classer les nouvelles CVE
                </Bouton>
                <Bouton variante="contour" disabled={occupe} onClick={() => tache.mutate("/ia/index")}>
                  Réindexer les documents
                </Bouton>
              </div>
            }
          >
            Intelligence artificielle
          </TitreCarte>
          <dl className="grid gap-4 px-4 pb-4 sm:grid-cols-3">
            <div>
              <dt className="text-[13px] text-encre-2">Modèle de langage (Ollama)</dt>
              <dd>
                {ia.data.llm.modele} : {ia.data.llm.disponible ? "disponible" : <span className="text-act-texte">indisponible</span>}
              </dd>
            </div>
            <div>
              <dt className="text-[13px] text-encre-2">CVE classées par T1</dt>
              <dd className="tabular-nums">{nombre(ia.data.t1.classees)}</dd>
            </div>
            <div>
              <dt className="text-[13px] text-encre-2">Passages indexés</dt>
              <dd className="tabular-nums">
                {nombre(ia.data.rag.documents.cwe ?? 0)} CWE, {nombre(ia.data.rag.documents.cve ?? 0)} CVE
              </dd>
            </div>
          </dl>
          {ia.data.tache.nom && (
            <p className="border-t border-bord px-4 py-3 text-encre-2">
              Dernier traitement : {ia.data.tache.nom},{" "}
              {{ en_cours: "en cours", termine: "terminé", echec: "en échec" }[ia.data.tache.statut]}
              {ia.data.tache.duree_s != null && ` (${nombre(ia.data.tache.duree_s)} s)`}. {ia.data.tache.erreur}
            </p>
          )}
          {tache.error && <div className="px-4 pb-4"><Alerte>{tache.error.message}</Alerte></div>}
        </Carte>
      )}
      {runs.data && (
        <Carte>
          <TitreCarte>Derniers traitements de données</TitreCarte>
          <Tableau>
            <thead>
              <tr>
                <th>Début</th>
                <th>Traitement</th>
                <th>État</th>
                <th>Résultat</th>
              </tr>
            </thead>
            <tbody>
              {runs.data.items.map((r) => (
                <tr key={r.id}>
                  <td className="whitespace-nowrap tabular-nums">{dateHeure(r.started_at)}</td>
                  <td className="whitespace-nowrap">{r.source}</td>
                  <td className={r.status === "failed" ? "text-act-texte" : ""}>
                    {{ success: "Réussi", failed: "Échec", running: "En cours" }[r.status]}
                  </td>
                  <td className="text-[13px] break-words text-encre-2">{r.message}</td>
                </tr>
              ))}
            </tbody>
          </Tableau>
        </Carte>
      )}
    </div>
  );
}
