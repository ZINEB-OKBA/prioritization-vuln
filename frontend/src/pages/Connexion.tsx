import { type FormEvent, useState } from "react";
import { Alerte, Bouton, Champ, Saisie } from "@/components/ui";
import { useSession } from "@/lib/session";
import { useTheme } from "@/lib/theme";

export default function Connexion() {
  useTheme();
  const { entrer } = useSession();
  const [erreur, setErreur] = useState<string | null>(null);
  const [occupe, setOccupe] = useState(false);

  async function valider(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    setOccupe(true);
    setErreur(null);
    try {
      await entrer(String(f.get("utilisateur")), String(f.get("mdp")));
    } catch (err) {
      setErreur((err as Error).message);
      setOccupe(false);
    }
  }

  return (
    <main className="grid min-h-screen place-items-center p-4">
      <form onSubmit={valider} className="w-full max-w-sm space-y-4 rounded-lg border border-bord bg-surface p-6">
        <img src="/icone.svg" alt="" className="size-10" />
        <div>
          <h1 className="text-xl font-semibold">Priorisation des vulnérabilités</h1>
          <p className="mt-1 text-encre-2">Connecte-toi pour voir ce qu'il faut corriger en premier.</p>
        </div>
        <Champ label="Nom d'utilisateur">
          <Saisie name="utilisateur" autoComplete="username" autoFocus required />
        </Champ>
        <Champ label="Mot de passe">
          <Saisie name="mdp" type="password" autoComplete="current-password" required />
        </Champ>
        {erreur && <Alerte>{erreur}</Alerte>}
        <Bouton type="submit" occupe={occupe} className="w-full">
          Se connecter
        </Bouton>
      </form>
    </main>
  );
}
