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

      if (data.next) {
        window.location.assign(data.next);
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

  // 1. フォーム送信ボタン押下時
  document.addEventListener("submit", (e) => {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    const input = form.querySelector("input:not([type='submit']):not([type='button']), textarea");
    if (!input) return;
    e.preventDefault();
    submitQuery(input.value);
  }, true);

  // 2. 入力欄内でのEnter、または画面上での直接タイプ＋Enter
  document.addEventListener("keydown", (e) => {
    if (e.isComposing) return;
    const el = e.target;

    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      if (e.key === "Enter") {
        e.preventDefault(); // フォームの標準送信（?付きリロード）を確実に防止
        submitQuery(el.value);
      }
      return;
    }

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
