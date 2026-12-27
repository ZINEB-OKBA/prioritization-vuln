import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router";
import Cadre from "./components/Cadre";
import { Attente } from "./components/ui";
import { useSession } from "./lib/session";
import Connexion from "./pages/Connexion";

const TableauDeBord = lazy(() => import("./pages/TableauDeBord"));
const Vulnerabilites = lazy(() => import("./pages/Vulnerabilites"));
const Actifs = lazy(() => import("./pages/Actifs"));
const Actif = lazy(() => import("./pages/Actif"));
const Priorisation = lazy(() => import("./pages/Priorisation"));
const Assistant = lazy(() => import("./pages/Assistant"));
const Modele = lazy(() => import("./pages/Modele"));
const Administration = lazy(() => import("./pages/Administration"));

export default function App() {
  const { session, pret, peut } = useSession();
  if (!pret) return <Attente />;
  if (!session) return <Connexion />;
  return (
    <Cadre>
      <Suspense fallback={<Attente />}>
        <Routes>
          <Route index element={<TableauDeBord />} />
          <Route path="priorites" element={<Priorisation />} />
          <Route path="vulnerabilites" element={<Vulnerabilites />} />
          <Route path="actifs" element={<Actifs />} />
          <Route path="actifs/:id" element={<Actif />} />
          <Route path="assistant" element={<Assistant />} />
          <Route path="modele" element={<Modele />} />
          {peut("admin") && <Route path="administration" element={<Administration />} />}
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Suspense>
    </Cadre>
  );
}
