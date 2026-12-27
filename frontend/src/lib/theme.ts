import { useEffect, useState } from "react";

const CLE = "vpp_theme";
const systeme = () => (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");

export function useTheme() {
  const [theme, setTheme] = useState(() => localStorage.getItem(CLE) ?? systeme());
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);
  return {
    sombre: theme === "dark",
    basculer: () => {
      const suivant = theme === "dark" ? "light" : "dark";
      localStorage.setItem(CLE, suivant);
      setTheme(suivant);
    },
  };
}
