/** Client HTTP. Le jeton d'accès reste en mémoire ; le renouvellement passe par un cookie HttpOnly. */

export type Role = "admin" | "analyste" | "lecteur";
export type Session = { user: string; role: Role };

let jeton: string | null = null;
let renouvellement: Promise<Session | null> | null = null;
let surExpiration: () => void = () => {};

export function quandSessionExpire(fn: () => void) {
  surExpiration = fn;
}

export class ErreurApi extends Error {
  constructor(
    message: string,
    public statut: number,
  ) {
    super(message);
  }
}

async function lireErreur(res: Response): Promise<ErreurApi> {
  let message = res.status >= 500 ? "Un service ne répond pas. Réessaie dans un instant." : `Erreur ${res.status}`;
  try {
    const { detail, error } = await res.json();
    if (typeof detail === "string") message = detail;
    else if (Array.isArray(detail)) message = detail.map((d) => d.msg.replace(/^Value error, /, "")).join(". ");
    else if (error) message = "Trop de requêtes. Patiente une minute.";
  } catch {
    /* réponse sans JSON : message générique */
  }
  return new ErreurApi(message, res.status);
}

function accepter(data: { access_token: string; user: string; role: Role }): Session {
  jeton = data.access_token;
  return { user: data.user, role: data.role };
}

/** Un seul renouvellement à la fois, partagé par toutes les requêtes en attente. */
export function renouveler(): Promise<Session | null> {
  renouvellement ??= fetch("/auth/refresh", { method: "POST" })
    .then(async (r) => {
      if (r.ok) return accepter(await r.json());
      if (r.status === 401) return null;
      throw await lireErreur(r);
    })
    .finally(() => {
      renouvellement = null;
    });
  return renouvellement;
}

export async function connexion(username: string, password: string): Promise<Session> {
  const res = await fetch("/auth/login", { method: "POST", body: new URLSearchParams({ username, password }) });
  if (res.status === 401) throw new ErreurApi("Nom d'utilisateur ou mot de passe incorrect.", 401);
  if (!res.ok) throw await lireErreur(res);
  return accepter(await res.json());
}

export async function deconnexion() {
  await requete("/auth/logout", { method: "POST" }).catch(() => {});
  jeton = null;
}

export async function requete(chemin: string, init: RequestInit = {}): Promise<Response> {
  const envoyer = () =>
    fetch(chemin, { ...init, headers: { ...init.headers, ...(jeton ? { Authorization: `Bearer ${jeton}` } : {}) } });
  let res = await envoyer();
  if (res.status === 401) {
    if (await renouveler()) res = await envoyer();
    if (res.status === 401) {
      jeton = null;
      surExpiration();
      throw new ErreurApi("Session expirée. Reconnecte-toi.", 401);
    }
  }
  if (!res.ok) throw await lireErreur(res);
  return res;
}

export async function api<T>(chemin: string, methode = "GET", corps?: unknown): Promise<T> {
  const fichier = corps instanceof FormData;
  const res = await requete(chemin, {
    method: methode,
    body: corps === undefined ? undefined : fichier ? corps : JSON.stringify(corps),
    headers: corps === undefined || fichier ? {} : { "Content-Type": "application/json" },
  });
  return (res.status === 204 ? undefined : await res.json()) as T;
}

/** Construit une chaîne de requête en ignorant les valeurs vides. */
export function params(p: Record<string, string | number | boolean | null | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) if (v !== null && v !== undefined && v !== "" && v !== false) q.set(k, String(v));
  return q.size ? `?${q}` : "";
}
