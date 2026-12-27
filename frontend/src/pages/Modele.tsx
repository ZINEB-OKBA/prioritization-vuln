import { useQuery } from "@tanstack/react-query";
import { Alerte, Attente, Carte, cn, EnTete, Tableau, TitreCarte } from "@/components/ui";
import { api } from "@/lib/api";
import { date, nombre, pourcent } from "@/lib/format";

type Mesures = {
  accuracy: number;
  precision_macro: number;
  recall_macro: number;
  f1_macro: number;
  par_classe: Record<string, { precision: number; recall: number; f1: number; n: number }>;
  matrice_confusion: number[][];
};
type T1 = {
  version: string;
  modele: string;
  entraine_le: string;
  decoupage: { entrainement: number[]; validation: number[]; test: number[] };
  n_train: number;
  n_val: number;
  n_test: number;
  comparaison_validation: Record<string, { f1_macro: number; accuracy: number }>;
  test: Mesures;
  reference_majoritaire: Mesures;
  sans_score_officiel: { classe: string; total: number }[];
};
const dec = (v: number) => v.toLocaleString("fr-FR", { minimumFractionDigits: 3, maximumFractionDigits: 3 });
const NOMS: Record<string, string> = {
  "logreg_C0.3": "TF-IDF + régression logistique (C = 0,3)",
  logreg_C1: "TF-IDF + régression logistique (C = 1)",
  logreg_C3: "TF-IDF + régression logistique (C = 3)",
  lightgbm_200: "TF-IDF + LightGBM (200 arbres)",
};

export default function Modele() {
  const { data: m, error } = useQuery({ queryKey: ["ia", "t1"], queryFn: () => api<T1>("/ia/t1") });
  if (error) return <Alerte>{error.message}</Alerte>;
  if (!m) return <Attente lignes={10} />;
  const classes = Object.keys(m.test.par_classe);
  const lignes: [string, keyof Mesures][] = [
    ["F1 macro", "f1_macro"],
    ["Exactitude", "accuracy"],
    ["Précision macro", "precision_macro"],
    ["Rappel macro", "recall_macro"],
  ];
  return (
    <>
      <EnTete
        titre="Classification de la sévérité (T1)"
        note={`${NOMS[m.modele] ?? m.modele}, version ${m.version}, entraîné le ${date(m.entraine_le)}`}
      />
      <div className="grid gap-4 xl:grid-cols-2">
        <Carte>
          <TitreCarte note={`${nombre(m.n_test)} CVE de ${m.decoupage.test.join(", ")}, jamais vues par le modèle`}>
            Résultats sur le jeu de test
          </TitreCarte>
          <Tableau>
            <thead>
              <tr>
                <th>Mesure</th>
                <th>Modèle retenu</th>
                <th>Classe majoritaire</th>
              </tr>
            </thead>
            <tbody>
              {lignes.map(([nom, cle]) => (
                <tr key={cle}>
                  <td>{nom}</td>
                  <td className="font-semibold tabular-nums">{dec(m.test[cle] as number)}</td>
                  <td className="text-encre-2 tabular-nums">{dec(m.reference_majoritaire[cle] as number)}</td>
                </tr>
              ))}
            </tbody>
          </Tableau>
          <p className="border-t border-bord p-4 text-[13px] leading-relaxed text-encre-2">
            Ces prédictions sont une aide, pas une référence. Elles n'entrent jamais dans le score de priorité : quand le
            CVSS officiel existe, c'est lui qui compte.
          </p>
        </Carte>

        <Carte>
          <TitreCarte note={`Choix fait sur ${m.decoupage.validation.join(", ")} (${nombre(m.n_val)} CVE), sans regarder le test`}>
            Modèles comparés
          </TitreCarte>
          <Tableau>
            <thead>
              <tr>
                <th>Modèle</th>
                <th>F1 macro</th>
                <th>Exactitude</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(m.comparaison_validation)
                .sort((a, b) => b[1].f1_macro - a[1].f1_macro)
                .map(([nom, v]) => (
                  <tr key={nom} className={cn(nom === m.modele && "font-semibold")}>
                    <td>
                      {NOMS[nom] ?? nom}
                      {nom === m.modele && ", retenu"}
                    </td>
                    <td className="tabular-nums">{dec(v.f1_macro)}</td>
                    <td className="tabular-nums">{dec(v.accuracy)}</td>
                  </tr>
                ))}
            </tbody>
          </Tableau>
          <p className="border-t border-bord p-4 text-[13px] text-encre-2">
            Entraînement sur {m.decoupage.entrainement.join(" et ")} ({nombre(m.n_train)} CVE), puis réentraînement du modèle
            retenu avec {m.decoupage.validation.join(", ")}.
          </p>
        </Carte>

        <Carte>
          <TitreCarte note="Part de chaque classe réelle, par classe prédite">Matrice de confusion</TitreCarte>
          <div className="overflow-x-auto px-4 pb-4">
            <table className="w-full min-w-96 border-separate border-spacing-0.5 text-center tabular-nums">
              <thead>
                <tr className="text-[13px] text-encre-2">
                  <th className="text-left font-medium">Réelle \ prédite</th>
                  {classes.map((c) => (
                    <th key={c} className="pb-1 font-medium">
                      {c}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {m.test.matrice_confusion.map((ligne, i) => {
                  const total = ligne.reduce((a, b) => a + b, 0);
                  return (
                    <tr key={classes[i]}>
                      <th className="pr-2 text-left text-[13px] font-medium">{classes[i]}</th>
                      {ligne.map((n, j) => {
                        const part = total ? n / total : 0;
                        return (
                          <td
                            key={classes[j]}
                            title={`${nombre(n)} CVE`}
                            className="rounded-[3px] py-3"
                            style={{
                              background: `color-mix(in oklab, var(--accent) ${Math.round(part * 100)}%, var(--creux))`,
                              color: part > 0.5 ? "var(--accent-encre)" : undefined,
                            }}
                          >
                            {Math.round(part * 100)} %
                          </td>
                        );
                      })}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Carte>

        <Carte>
          <TitreCarte>Détail par classe</TitreCarte>
          <Tableau>
            <thead>
              <tr>
                <th>Classe</th>
                <th>Précision</th>
                <th>Rappel</th>
                <th>F1</th>
                <th>CVE de test</th>
                <th>Sans score officiel</th>
              </tr>
            </thead>
            <tbody>
              {classes.map((c) => {
                const v = m.test.par_classe[c];
                return (
                  <tr key={c} className="tabular-nums">
                    <td>{c}</td>
                    <td>{pourcent(v.precision)}</td>
                    <td>{pourcent(v.recall)}</td>
                    <td className="font-semibold">{dec(v.f1)}</td>
                    <td>{nombre(v.n)}</td>
                    <td>{nombre(m.sans_score_officiel.find((s) => s.classe === c)?.total ?? 0)}</td>
                  </tr>
                );
              })}
            </tbody>
          </Tableau>
          <p className="border-t border-bord p-4 text-[13px] text-encre-2">
            La dernière colonne compte les CVE sans CVSS v3, classées par le modèle en attendant l'analyse du NVD.
          </p>
        </Carte>
      </div>
    </>
  );
}
