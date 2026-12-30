import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { registerFeatures } from "./features";
import { I18nProvider } from "./lib/i18n";
import "./styles/tokens.css";
import "./styles/glass.css";

registerFeatures();

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <I18nProvider>
      <App />
    </I18nProvider>
  </StrictMode>
);
