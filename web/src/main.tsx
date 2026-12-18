import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@lyco-team/lilyco-ui/clarity.css";
import "./styles.css";
import App from "./App";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
