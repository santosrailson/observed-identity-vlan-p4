(() => {
  "use strict";

  const form = document.querySelector("#login-form");
  const password = document.querySelector("#login-password");
  const error = document.querySelector("#login-error");

  if (!form || !password || !error) return;

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.hidden = true;
    const submit = form.querySelector("button[type='submit']");
    submit.disabled = true;
    submit.textContent = "Validando…";
    try {
      const response = await fetch("/api/session", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ password: password.value }),
      });
      const documentBody = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(documentBody.detail || "Não foi possível iniciar a sessão.");
      window.location.assign("/");
    } catch (reason) {
      error.textContent = reason instanceof Error ? reason.message : "Não foi possível iniciar a sessão.";
      error.hidden = false;
      password.select();
    } finally {
      submit.disabled = false;
      submit.textContent = "Entrar com segurança";
    }
  });
})();
