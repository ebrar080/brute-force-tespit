document.addEventListener("DOMContentLoaded", () => {
  const token = document.querySelector('meta[name="csrf-token"]')?.content;
  const feedback = document.getElementById("ipFeedback");
  const form = document.getElementById("ipForm");
  const send = async (url, method, body) => fetch(url, {
    method,
    headers: { "Content-Type": "application/json", "X-CSRFToken": token },
    body: body ? JSON.stringify(body) : undefined,
    credentials: "same-origin",
  });
  form?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const values = new FormData(form);
    try {
      const response = await send("/api/ip-management", "POST", {
        ip_address: values.get("ip_address"), action: values.get("action"), reason: values.get("reason"),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Kayıt yapılamadı.");
      window.location.reload();
    } catch (error) { feedback.textContent = error.message; }
  });
  document.querySelectorAll(".ip-toggle").forEach((button) => button.addEventListener("click", async () => {
    try {
      const active = button.dataset.active !== "true";
      const response = await send(`/api/ip-management/${button.dataset.id}`, "PATCH", { is_active: active });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Durum güncellenemedi.");
      window.location.reload();
    } catch (error) { feedback.textContent = error.message; }
  }));
});
