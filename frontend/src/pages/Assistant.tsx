import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, LoaderCircle, Plus, Send, Trash2 } from "lucide-react";
import { type FormEvent, useEffect, useRef, useState } from "react";
import Markdown from "react-markdown";
import { Link } from "react-router";
import FicheCve, { useFicheCve } from "@/components/FicheCve";
import { Alerte, Bouton, Carte, Case, cn, EnTete, Etiquette } from "@/components/ui";
import { api, requete } from "@/lib/api";
import { nombre } from "@/lib/format";

type Source = { type: string; ref: string; titre: string; url: string | null };
type Meta = {
  agents?: { nom: string; outils: { outil: string; ms: number }[] }[];
  sources?: Source[];
  contexte_repris?: boolean;
  duree_ms?: number;
  synthese?: string | null;
  synthese_rejetee?: string[];
};
type Message = { id?: number; role: "user" | "assistant"; content: string; meta?: Meta | null; enCours?: "agents" | "synthese" };
type Etat = { llm: { modele: string; disponible: boolean } };

const AGENTS: Record<string, string> = {
  analyste: "Analyste",
  threat_intelligence: "Threat Intelligence",
  priorisation: "Priorisation",
};
const EXEMPLES = [
  "Que faut-il corriger en premier ?",
  "Quels sont les risques de l'API de paiement ?",
  "La CVE-2023-44487 est-elle exploitée ?",
  "Quelle est la sévérité de CVE-2024-1597 ?",
  "Pourquoi CVE-2025-24813 passe-t-elle avant CVE-2024-50379 ?",
  "Comment se protéger d'une injection SQL ?",
];

export default function Assistant() {
  const cache = useQueryClient();
  const [cid, setCid] = useState<string | null>(null);
  const [messages, setMessages] = useState<Message[]>([]);
  const [saisie, setSaisie] = useState("");
  const [synthese, setSynthese] = useState(true);
  const [occupe, setOccupe] = useState(false);
  const [erreur, setErreur] = useState<string | null>(null);
  const arret = useRef<AbortController | null>(null);
  const fin = useRef<HTMLDivElement>(null);
  const etat = useQuery({ queryKey: ["ia", "status"], queryFn: () => api<Etat>("/ia/status") });
  const conversations = useQuery({
    queryKey: ["conversations"],
    queryFn: () => api<{ id: string; title: string }[]>("/ia/conversations"),
  });
  const llm = etat.data?.llm;

  useEffect(() => () => arret.current?.abort(), []);
  useEffect(() => {
    // Accolades nécessaires : les navigateurs récents font renvoyer une promesse à scrollIntoView
    fin.current?.scrollIntoView({ block: "end" });
  }, [messages]);

  function nouvelle() {
    arret.current?.abort();
    setCid(null);
    setMessages([]);
    setErreur(null);
  }

  async function ouvrir(id: string) {
    nouvelle();
    try {
      setMessages(await api<Message[]>(`/ia/conversations/${id}`));
      setCid(id);
    } catch (e) {
      setErreur((e as Error).message);
    }
  }

  async function supprimer(id: string) {
    await api(`/ia/conversations/${id}`, "DELETE").catch((e) => setErreur(e.message));
    if (id === cid) nouvelle();
    cache.invalidateQueries({ queryKey: ["conversations"] });
  }

  async function demander(question: string) {
    if (!question.trim() || occupe) return;
    const controle = new AbortController();
    arret.current = controle;
    const majDernier = (f: (m: Message) => Message) => {
      if (!controle.signal.aborted) setMessages((ms) => [...ms.slice(0, -1), f(ms[ms.length - 1])]);
    };
    setErreur(null);
    setSaisie("");
    setOccupe(true);
    setMessages((m) => [...m, { role: "user", content: question }, { role: "assistant", content: "", enCours: "agents" }]);
    try {
      const res = await requete("/ia/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question, conversation_id: cid, synthese: synthese && llm?.disponible !== false }),
        signal: controle.signal,
      });
      const lecteur = res.body!.pipeThrough(new TextDecoderStream()).getReader();
      let tampon = "";
      for (;;) {
        const { done, value } = await lecteur.read();
        if (done) break;
        tampon += value;
        const blocs = tampon.split("\n\n");
        tampon = blocs.pop()!;
        for (const bloc of blocs) {
          const type = /^event: (.+)$/m.exec(bloc)?.[1];
          const d = JSON.parse(/^data: (.+)$/m.exec(bloc)?.[1] ?? "{}");
          if (controle.signal.aborted) return;
          if (type === "debut") {
            setCid(d.conversation_id);
            cache.invalidateQueries({ queryKey: ["conversations"] });
          } else if (type === "reponse") {
            majDernier((m) => ({ ...m, content: d.content, meta: d.meta, enCours: d.synthese_en_cours ? "synthese" : undefined }));
          } else if (type === "synthese") {
            majDernier((m) => ({ ...m, meta: { ...m.meta, ...d }, enCours: undefined }));
          } else if (type === "erreur") throw new Error(d.message);
        }
      }
    } catch (e) {
      if (!controle.signal.aborted) {
        setErreur((e as Error).message);
        setMessages((ms) => (ms.at(-1)?.content ? ms : ms.slice(0, -1)));
      }
    } finally {
      majDernier((m) => ({ ...m, enCours: undefined }));
      setOccupe(false);
    }
  }

  return (
    <>
      <EnTete titre="Assistant" note="Les réponses viennent des données de la plateforme, avec leurs sources. L'assistant ne modifie rien.">
        <Case
          label="Résumé par le modèle local"
          checked={synthese && llm?.disponible !== false}
          disabled={llm?.disponible === false}
          onChange={(e) => setSynthese(e.target.checked)}
        />
      </EnTete>
      <div className="grid gap-4 lg:grid-cols-[1fr_15rem]">
        <Carte className="flex h-[calc(100vh-11rem)] min-h-96 min-w-0 flex-col">
          <div className="flex-1 space-y-5 overflow-y-auto p-4 sm:p-5" aria-live="polite">
            {!messages.length && (
              <div className="grid h-full place-content-center gap-4">
                <p className="text-center text-encre-2">Pose une question, ou pars d'un exemple.</p>
                <div className="grid gap-2 sm:grid-cols-2">
                  {EXEMPLES.map((q) => (
                    <button
                      key={q}
                      type="button"
                      onClick={() => demander(q)}
                      className="rounded-md border border-bord px-3 py-2.5 text-left hover:bg-creux"
                    >
                      {q}
                    </button>
                  ))}
                </div>
              </div>
            )}
            {messages.map((m, i) =>
              m.role === "user" ? (
                <p key={i} className="ml-auto w-fit max-w-[80%] rounded-lg bg-creux px-3.5 py-2">
                  {m.content}
                </p>
              ) : (
                <Reponse key={i} message={m} modele={llm?.modele} />
              ),
            )}
            {erreur && <Alerte>{erreur}</Alerte>}
            <div ref={fin} />
          </div>
          <form
            onSubmit={(e: FormEvent) => {
              e.preventDefault();
              demander(saisie);
            }}
            className="flex items-end gap-2 border-t border-bord p-3"
          >
            <textarea
              value={saisie}
              onChange={(e) => setSaisie(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  demander(saisie);
                }
              }}
              rows={1}
              maxLength={1000}
              aria-label="Question"
              placeholder="Quelle CVE traiter en premier sur le portail client ?"
              className="field-sizing-content max-h-40 min-h-9 flex-1 resize-none rounded-md border border-bord bg-surface px-3 py-2 placeholder:text-encre-2"
            />
            <Bouton type="submit" occupe={occupe} disabled={!saisie.trim()}>
              {!occupe && <Send />} Envoyer
            </Bouton>
          </form>
        </Carte>

        <aside className="min-w-0">
          <Bouton variante="contour" className="mb-2 w-full" onClick={nouvelle}>
            <Plus /> Nouvelle conversation
          </Bouton>
          <ul className="space-y-0.5">
            {conversations.data?.map((c) => (
              <li key={c.id} className={cn("group flex items-center rounded-md hover:bg-creux", c.id === cid && "bg-creux")}>
                <button
                  type="button"
                  disabled={occupe}
                  onClick={() => ouvrir(c.id)}
                  className="min-w-0 flex-1 truncate px-2.5 py-2 text-left"
                  title={c.title}
                >
                  {c.title}
                </button>
                <button
                  type="button"
                  disabled={occupe}
                  onClick={() => supprimer(c.id)}
                  aria-label={`Supprimer « ${c.title} »`}
                  className="p-2 text-encre-2 opacity-0 group-hover:opacity-100 hover:text-encre focus-visible:opacity-100"
                >
                  <Trash2 className="size-3.5" />
                </button>
              </li>
            ))}
          </ul>
        </aside>
      </div>
      <FicheCve />
    </>
  );
}

function Reponse({ message: m, modele }: { message: Message; modele?: string }) {
  const { ouvrir } = useFicheCve();
  if (!m.content)
    return (
      <p className="flex items-center gap-2 text-encre-2">
        <LoaderCircle className="size-4 animate-spin" /> Les agents consultent les données…
      </p>
    );
  const meta = m.meta ?? {};
  return (
    <div className="max-w-[92%] space-y-3">
      {(m.enCours === "synthese" || meta.synthese) && (
        <div className="border-l-2 border-accent pl-3">
          {meta.synthese ? (
            <>
              <p className="leading-relaxed whitespace-pre-line">{meta.synthese}</p>
              <p className="mt-1 text-xs text-encre-2">
                Résumé rédigé par {modele ?? "le modèle local"}. En cas d'écart, le détail ci-dessous fait foi.
              </p>
            </>
          ) : (
            <p className="flex items-center gap-2 text-encre-2">
              <LoaderCircle className="size-4 animate-spin" /> Rédaction du résumé. La réponse complète est déjà ci-dessous.
            </p>
          )}
        </div>
      )}
      <div className="space-y-2 leading-relaxed [&_li]:mt-1 [&_ol]:list-decimal [&_ol]:pl-5 [&_ul]:list-disc [&_ul]:pl-5">
        <Markdown>{m.content}</Markdown>
      </div>
      {!!meta.sources?.length && (
        <div className="flex flex-wrap items-center gap-1.5 text-[13px]">
          <span className="text-encre-2">Sources :</span>
          {meta.sources.map((s) => {
            const style = "inline-flex items-center gap-1 rounded border border-bord px-1.5 py-0.5 hover:bg-creux";
            if (s.type === "actif")
              return (
                <Link key={s.ref} to={`/actifs/${s.ref}`} className={style}>
                  {s.titre}
                </Link>
              );
            if (s.type === "cwe")
              return (
                <a key={s.titre} href={s.url!} target="_blank" rel="noreferrer" className={style} title={s.titre}>
                  {s.ref} <ExternalLink className="size-3" />
                </a>
              );
            return (
              <button key={s.ref} type="button" onClick={() => ouvrir(s.ref)} className={style}>
                {s.ref}
              </button>
            );
          })}
        </div>
      )}
      {!!meta.agents?.length && (
        <div className="flex flex-wrap items-center gap-1.5 text-[13px] text-encre-2">
          {meta.agents.map((a) => (
            <Etiquette key={a.nom}>
              <span title={a.outils.map((o) => `${o.outil} (${o.ms} ms)`).join(", ")}>Agent {AGENTS[a.nom]}</span>
            </Etiquette>
          ))}
          <span>{nombre((meta.duree_ms ?? 0) / 1000)} s</span>
          {meta.contexte_repris && <span>, d'après la question précédente</span>}
          {!!meta.synthese_rejetee?.length && (
            <span title={meta.synthese_rejetee.join(", ")}>, résumé écarté car non conforme aux données</span>
          )}
        </div>
      )}
    </div>
  );
}
