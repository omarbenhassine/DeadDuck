import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App.tsx";
import { signIn } from "./api.ts";
import "./style.css";

const root = document.getElementById("root");
if (root) {
  await signIn().catch(() => undefined);
  createRoot(root).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
