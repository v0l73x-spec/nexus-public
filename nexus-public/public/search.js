(() => {
  "use strict";

  async function submitQuery(rawValue) {
    const q = String(rawValue || "");
    const resultEl = document.getElementById("search-result");

    try {
      const res = await fetch("/api/search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ q })
      });
      if (!res.ok) return;
      const data = await res.json();

      if (data.refresh) {
        window.location.reload();
        return;
      }

      if (resultEl) {
        const trimmed = q.trim();
        resultEl.textContent = trimmed
          ? `「${trimmed}」に一致するノートは見つかりませんでした。`
          : "検索キーワードを入力してください。";
      }
    } catch {
      if (resultEl) {
        resultEl.textContent = "現在検索サービスを利用できません。";
      }
    }
  }

  // ページ内のすべてのフォーム送信をフック
  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    const input = form.querySelector("input, textarea");
    if (!input) return;
    e.preventDefault();
    submitQuery(input.value);
  });

  // <form>タグを使わずに<input>単体で編集された場合でもEnterキーで動作するよう補助
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || e.isComposing) return;
    const el = e.target;
    if (!(el instanceof HTMLInputElement)) return;
    if (el.form) return; // form内ならsubmitイベントに任せる
    e.preventDefault();
    submitQuery(el.value);
  });
})();
