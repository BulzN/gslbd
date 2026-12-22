import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./fonts.css";
import "@/components/arc/foundation.css";
import "./global.css";
import { App } from "./App";

// The page follows the system appearance; Arc reads data-theme on <html>.
const dark = window.matchMedia("(prefers-color-scheme: dark)");
const applyTheme = () => {
  document.documentElement.dataset.theme = dark.matches ? "dark" : "light";
};
applyTheme();
dark.addEventListener("change", applyTheme);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
