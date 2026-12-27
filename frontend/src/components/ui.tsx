/** Composants d'interface, construits sur Radix et Tailwind à la manière de shadcn/ui. */
import { cva, type VariantProps } from "class-variance-authority";
import { clsx, type ClassValue } from "clsx";
import { ChevronLeft, ChevronRight, LoaderCircle, TriangleAlert, X } from "lucide-react";
import { Dialog as RDialog } from "radix-ui";
import type { ComponentProps, ReactNode } from "react";
import { twMerge } from "tailwind-merge";
import { DECISIONS, nombre, SEVERITES } from "@/lib/format";
import type { Decision } from "@/lib/types";

export const cn = (...c: ClassValue[]) => twMerge(clsx(c));

const bouton = cva(
  "inline-flex shrink-0 items-center justify-center gap-2 rounded-md font-medium whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-50 [&_svg]:size-4",
  {
    variants: {
      variante: {
        plein: "bg-accent text-accent-encre hover:opacity-90",
        contour: "border border-bord bg-surface hover:bg-creux",
        discret: "text-encre-2 hover:bg-creux hover:text-encre",
        danger: "bg-act text-white hover:opacity-90",
      },
      taille: { normal: "h-9 px-3.5", petit: "h-8 px-2.5 text-[13px]", icone: "size-9" },
    },
    defaultVariants: { variante: "plein", taille: "normal" },
  },
);

export function Bouton({
  variante,
  taille,
  occupe,
  className,
  children,
  ...p
}: ComponentProps<"button"> & VariantProps<typeof bouton> & { occupe?: boolean }) {
  return (
    <button type="button" {...p} disabled={p.disabled || occupe} className={cn(bouton({ variante, taille }), className)}>
      {occupe && <LoaderCircle className="animate-spin" />}
      {children}
    </button>
  );
}

export const Carte = ({ className, ...p }: ComponentProps<"section">) => (
  <section {...p} className={cn("rounded-lg border border-bord bg-surface", className)} />
);

export const TitreCarte = ({ children, note, action }: { children: ReactNode; note?: ReactNode; action?: ReactNode }) => (
  <div className="flex items-start justify-between gap-3 px-4 pt-4 pb-3">
    <div>
      <h2 className="font-semibold">{children}</h2>
      {note && <p className="mt-0.5 text-[13px] text-encre-2">{note}</p>}
    </div>
    {action}
  </div>
);

export function EnTete({ titre, note, children }: { titre: string; note?: ReactNode; children?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{titre}</h1>
        {note && <p className="mt-1 text-encre-2">{note}</p>}
      </div>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  );
}

const champ =
  "h-9 w-full min-w-0 rounded-md border border-bord bg-surface px-3 text-sm placeholder:text-encre-2 disabled:opacity-60";
export const Saisie = ({ className, ...p }: ComponentProps<"input">) => <input {...p} className={cn(champ, className)} />;

export function Choix({
  options,
  vide,
  className,
  ...p
}: ComponentProps<"select"> & { options: Record<string, string>; vide?: string }) {
  return (
    <select {...p} className={cn(champ, "pr-8", className)}>
      {vide !== undefined && <option value="">{vide}</option>}
      {Object.entries(options).map(([v, l]) => (
        <option key={v} value={v}>
          {l}
        </option>
      ))}
    </select>
  );
}

export const Champ = ({ label, aide, children }: { label: string; aide?: string; children: ReactNode }) => (
  <label className="block">
    <span className="mb-1 block text-[13px] font-medium">{label}</span>
    {children}
    {aide && <span className="mt-1 block text-xs text-encre-2">{aide}</span>}
  </label>
);

export const Case = ({ label, ...p }: ComponentProps<"input"> & { label: string }) => (
  <label className="flex h-9 cursor-pointer items-center gap-2 whitespace-nowrap">
    <input type="checkbox" {...p} className="size-4 accent-(--accent)" />
    {label}
  </label>
);

export function PastilleDecision({ decision }: { decision: Decision }) {
  const d = DECISIONS[decision];
  return (
    <span className="inline-flex items-center gap-1.5 font-medium whitespace-nowrap" style={{ color: d.texte }}>
      <span className="size-2.5 rounded-[3px]" style={{ background: d.couleur }} />
      {d.label}
    </span>
  );
}

export function Severite({ valeur, score }: { valeur: string | null; score?: number | null }) {
  if (!valeur) return <span className="text-encre-2">Sans score</span>;
  return (
    <span className={cn("whitespace-nowrap", valeur === "CRITICAL" && "font-semibold")}>
      {score != null && <span className="mr-1.5 tabular-nums">{nombre(score)}</span>}
      <span className="text-encre-2">{SEVERITES[valeur]}</span>
    </span>
  );
}

export const Kev = () => (
  <span
    title="Exploitation réelle confirmée par la CISA"
    className="rounded border border-(--act) px-1 py-px text-[11px] font-semibold text-act-texte"
  >
    KEV
  </span>
);

export const Etiquette = ({ children }: { children: ReactNode }) => (
  <span className="rounded bg-creux px-1.5 py-0.5 text-xs text-encre-2">{children}</span>
);

export const Attente = ({ lignes = 5 }: { lignes?: number }) => (
  <div className="space-y-2 p-4" role="status" aria-label="Chargement">
    {Array.from({ length: lignes }, (_, i) => (
      <div key={i} className="h-7 animate-pulse rounded bg-creux" />
    ))}
  </div>
);

export const Vide = ({ children }: { children: ReactNode }) => (
  <div className="px-4 py-12 text-center text-encre-2">{children}</div>
);

export const Alerte = ({ children, ton = "erreur" }: { children: ReactNode; ton?: "erreur" | "info" }) => (
  <div
    role={ton === "erreur" ? "alert" : "status"}
    className={cn(
      "flex items-start gap-2 rounded-md border px-3 py-2",
      ton === "erreur" ? "border-(--act) text-act-texte" : "border-bord bg-creux",
    )}
  >
    {ton === "erreur" && <TriangleAlert className="mt-0.5 size-4 shrink-0" />}
    <div className="min-w-0">{children}</div>
  </div>
);

export const Tableau = ({ children }: { children: ReactNode }) => (
  <div className="overflow-x-auto">
    <table className="w-full border-collapse [&_td]:border-t [&_td]:border-bord [&_td]:px-3 [&_td]:py-2.5 [&_th]:px-3 [&_th]:py-2 [&_th]:text-left [&_th]:text-[13px] [&_th]:font-medium [&_th]:whitespace-nowrap [&_th]:text-encre-2">
      {children}
    </table>
  </div>
);

export function Pages({
  total,
  debut,
  pas,
  plafonne,
  aller,
}: {
  total: number;
  debut: number;
  pas: number;
  plafonne?: boolean;
  aller: (debut: number) => void;
}) {
  if (!total) return null;
  return (
    <div className="flex items-center justify-between gap-3 border-t border-bord px-4 py-2.5 text-encre-2">
      <span className="tabular-nums">
        {nombre(debut + 1)} à {nombre(Math.min(debut + pas, total))} sur {plafonne && "plus de "}
        {nombre(total)}
      </span>
      <div className="flex gap-1">
        <Bouton variante="contour" taille="petit" disabled={debut === 0} onClick={() => aller(Math.max(0, debut - pas))}>
          <ChevronLeft /> Précédent
        </Bouton>
        <Bouton variante="contour" taille="petit" disabled={debut + pas >= total} onClick={() => aller(debut + pas)}>
          Suivant <ChevronRight />
        </Bouton>
      </div>
    </div>
  );
}

export function Fenetre({
  ouverte,
  fermer,
  titre,
  description,
  lateral,
  children,
}: {
  ouverte: boolean;
  fermer: () => void;
  titre: ReactNode;
  description?: string;
  lateral?: boolean;
  children: ReactNode;
}) {
  return (
    <RDialog.Root open={ouverte} onOpenChange={(o) => !o && fermer()}>
      <RDialog.Portal>
        <RDialog.Overlay className="fixed inset-0 z-40 bg-black/40" />
        <RDialog.Content
          {...(description ? {} : { "aria-describedby": undefined })}
          className={cn(
            "fixed z-50 overflow-y-auto border-bord bg-surface shadow-xl focus:outline-none",
            lateral
              ? "inset-y-0 right-0 w-full max-w-2xl border-l"
              : "top-1/2 left-1/2 max-h-[90vh] w-[calc(100vw-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-lg border",
          )}
        >
          <div className="sticky top-0 z-10 flex items-start justify-between gap-3 border-b border-bord bg-surface px-5 py-4">
            <div>
              <RDialog.Title className="text-lg font-semibold">{titre}</RDialog.Title>
              {description && <RDialog.Description className="text-encre-2">{description}</RDialog.Description>}
            </div>
            <RDialog.Close asChild>
              <Bouton variante="discret" taille="icone" aria-label="Fermer" className="-mt-1 -mr-2">
                <X />
              </Bouton>
            </RDialog.Close>
          </div>
          <div className="p-5">{children}</div>
        </RDialog.Content>
      </RDialog.Portal>
    </RDialog.Root>
  );
}
