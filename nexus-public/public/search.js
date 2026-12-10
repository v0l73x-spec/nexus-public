(() => {
  "use strict";

  let keyBuffer = "";
  let keyTimer = null;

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
          ? `「${trimmed}」に一致する記事は見つかりませんでした。`
          : "キーワードを入力してください。";
      }
    } catch {
      if (resultEl) {
        resultEl.textContent = "現在検索サービスを利用できません。";
      }
    }
  }

  // 1. フォーム（<form>）がある場合の送信をフック
  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    const input = form.querySelector("input:not([type='submit']):not([type='button']), textarea");
    if (!input) return;
    e.preventDefault();
    submitQuery(input.value);
  }, true);

  // 2. <input>単体、または入力欄がないページでの直接タイプ＋Enterをフック
  document.addEventListener("keydown", (e) => {
    if (e.isComposing) return;
    const el = e.target;

    // 入力欄（input / textarea）にフォーカスがある時
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      if (e.key === "Enter" && !el.form) {
        e.preventDefault();
        submitQuery(el.value);
      }
      return;
    }

    // 入力欄がない場所でキーボード入力した時
    if (e.key === "Enter") {
      if (keyBuffer.trim()) {
        const val = keyBuffer;
        keyBuffer = "";
        clearTimeout(keyTimer);
        submitQuery(val);
      }
      return;
    }

    if (e.key === "Backspace") {
      keyBuffer = keyBuffer.slice(0, -1);
      return;
    }

    if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      keyBuffer = (keyBuffer + e.key).slice(-32);
      clearTimeout(keyTimer);
      keyTimer = setTimeout(() => {
        keyBuffer = "";
      }, 5000);
    }
  }, true);
})();
