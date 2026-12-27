/** Filtres conservés dans l'adresse : une vue filtrée se partage et survit au rechargement. */
import { Search } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { Saisie } from "./ui";

export function useFiltres() {
  const [sp, setSp] = useSearchParams();
  return {
    lire: (cle: string) => sp.get(cle) ?? "",
    debut: Math.max(0, Number(sp.get("debut")) || 0),
    changer: (valeurs: Record<string, string | boolean>) =>
      setSp(
        (p) => {
          for (const [k, v] of Object.entries(valeurs)) v ? p.set(k, String(v)) : p.delete(k);
          p.delete("debut");
          return p;
        },
        { replace: true },
      ),
    aller: (debut: number) =>
      setSp((p) => {
        debut ? p.set("debut", String(debut)) : p.delete("debut");
        return p;
      }),
  };
}

export function Recherche({
  valeur,
  changer,
  placeholder,
}: {
  valeur: string;
  changer: (v: string) => void;
  placeholder: string;
}) {
  const [saisie, setSaisie] = useState(valeur);
  useEffect(() => setSaisie(valeur), [valeur]);
  useEffect(() => {
    if (saisie === valeur) return;
    const t = setTimeout(() => changer(saisie), 350);
    return () => clearTimeout(t);
  }, [saisie]);
  return (
    <div className="relative min-w-52 flex-1">
      <Search className="absolute top-2.5 left-3 size-4 text-encre-2" />
      <Saisie
        type="search"
        aria-label={placeholder}
        placeholder={placeholder}
        className="pl-9"
        value={saisie}
        onChange={(e) => setSaisie(e.target.value)}
      />
    </div>
  );
}
