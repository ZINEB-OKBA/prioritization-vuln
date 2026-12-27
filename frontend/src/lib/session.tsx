import { useQueryClient } from "@tanstack/react-query";
import { createContext, type ReactNode, useContext, useEffect, useState } from "react";
import { connexion, deconnexion, quandSessionExpire, renouveler, type Role, type Session } from "./api";

type Contexte = {
  session: Session | null;
  pret: boolean;
  entrer: (u: string, p: string) => Promise<void>;
  sortir: () => Promise<void>;
  peut: (role: Role) => boolean;
};
const Ctx = createContext<Contexte | null>(null);
const NIVEAU: Record<Role, number> = { lecteur: 1, analyste: 2, admin: 3 };

export function FournisseurSession({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [pret, setPret] = useState(false);
  const cache = useQueryClient();

  useEffect(() => {
    quandSessionExpire(() => {
      setSession(null);
      cache.clear();
    });
    renouveler()
      .then(setSession)
      .catch(() => {})
      .finally(() => setPret(true));
  }, [cache]);

  return (
    <Ctx.Provider
      value={{
        session,
        pret,
        entrer: async (u, p) => setSession(await connexion(u, p)),
        sortir: async () => {
          await deconnexion();
          cache.clear();
          setSession(null);
        },
        peut: (role) => !!session && NIVEAU[session.role] >= NIVEAU[role],
      }}
    >
      {children}
    </Ctx.Provider>
  );
}

export function useSession() {
  const c = useContext(Ctx);
  if (!c) throw new Error("FournisseurSession absent");
  return c;
}
