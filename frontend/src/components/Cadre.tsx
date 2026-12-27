import {
  Boxes,
  BrainCircuit,
  Bug,
  LayoutDashboard,
  ListOrdered,
  LogOut,
  MessageSquareText,
  Moon,
  Settings,
  Sun,
} from "lucide-react";
import type { ReactNode } from "react";
import { NavLink } from "react-router";
import { ROLES } from "@/lib/format";
import { useSession } from "@/lib/session";
import { useTheme } from "@/lib/theme";
import { Bouton, cn } from "./ui";

const PAGES = [
  { vers: "/", nom: "Tableau de bord", icone: LayoutDashboard },
  { vers: "/priorites", nom: "Priorisation", icone: ListOrdered },
  { vers: "/vulnerabilites", nom: "Vulnérabilités", icone: Bug },
  { vers: "/actifs", nom: "Actifs", icone: Boxes },
  { vers: "/assistant", nom: "Assistant", icone: MessageSquareText },
  { vers: "/modele", nom: "Modèle T1", icone: BrainCircuit },
];

export default function Cadre({ children }: { children: ReactNode }) {
  const { session, sortir, peut } = useSession();
  const { sombre, basculer } = useTheme();
  const pages = peut("admin") ? [...PAGES, { vers: "/administration", nom: "Administration", icone: Settings }] : PAGES;
  return (
    <div className="lg:grid lg:min-h-screen lg:grid-cols-[14rem_1fr]">
      <aside className="border-b border-bord bg-surface lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col lg:border-r lg:border-b-0">
        <div className="hidden items-center gap-2.5 px-4 pt-5 pb-4 lg:flex">
          <img src="/icone.svg" alt="" className="size-8" />
          <span className="leading-tight font-semibold">
            Priorisation des
            <br />
            vulnérabilités
          </span>
        </div>
        <nav aria-label="Navigation principale" className="flex gap-1 overflow-x-auto p-2 lg:flex-col lg:px-3">
          {pages.map(({ vers, nom, icone: Icone }) => (
            <NavLink
              key={vers}
              to={vers}
              end={vers === "/"}
              className={({ isActive }) =>
                cn(
                  "flex items-center gap-2.5 rounded-md px-3 py-2 whitespace-nowrap",
                  isActive ? "bg-creux font-semibold" : "text-encre-2 hover:bg-creux hover:text-encre",
                )
              }
            >
              <Icone className="size-4 shrink-0" />
              {nom}
            </NavLink>
          ))}
        </nav>
        <div className="flex items-center gap-1 border-t border-bord px-3 py-2 lg:mt-auto">
          <div className="min-w-0 flex-1 px-1 leading-tight">
            <div className="truncate font-medium">{session?.user}</div>
            <div className="text-xs text-encre-2">{ROLES[session?.role ?? "lecteur"]}</div>
          </div>
          <Bouton variante="discret" taille="icone" onClick={basculer} aria-label={sombre ? "Thème clair" : "Thème sombre"}>
            {sombre ? <Sun /> : <Moon />}
          </Bouton>
          <Bouton variante="discret" taille="icone" onClick={sortir} aria-label="Se déconnecter">
            <LogOut />
          </Bouton>
        </div>
      </aside>
      <main className="mx-auto w-full max-w-7xl min-w-0 px-4 py-6 lg:px-8">{children}</main>
    </div>
  );
}
