// 在「下载软件」的卡片上补一枚审查结论的小标签，跟在「官方 / 社区」那一排后面。
// 卡片上有 data-mk-card="<包编号>"，结论来自本包扩展登记的 badges 方法。

const LABELS = { low: ["安全", "safe"], medium: ["谨慎", "caution"], high: ["风险", "risky"] };
const REFRESH_MS = 20000;

export function apply(ctx) {
  let verdicts = {};
  let language = "zh";
  try {
    const locale = (document.documentElement.lang || navigator.language || "zh").toLowerCase();
    language = locale.startsWith("en") ? "en" : "zh";
  } catch (error) {
    language = "zh";
  }

  function badgeFor(id) {
    const verdict = verdicts[id];
    const labels = verdict && LABELS[verdict.level];
    if (!labels) return null;
    const span = document.createElement("span");
    span.className = `mk-tag mpv-tag is-${verdict.level}`;
    span.textContent = language === "en" ? labels[1] : labels[0];
    if (verdict.summary) span.title = String(verdict.summary);
    return span;
  }

  function paint() {
    for (const card of document.querySelectorAll("[data-mk-card]")) {
      const id = card.getAttribute("data-mk-card");
      const tags = card.querySelector(".mk-tags");
      if (!id || !tags) continue;
      const existing = tags.querySelector(".mpv-tag");
      const badge = badgeFor(id);
      if (!badge) {
        if (existing) existing.remove();
        continue;
      }
      if (existing) {
        if (existing.className !== badge.className || existing.textContent !== badge.textContent) {
          existing.replaceWith(badge);
        }
        continue;
      }
      tags.appendChild(badge);
    }
  }

  async function refresh() {
    try {
      const result = await ctx.core.request("package.call", { package: ctx.id, method: "badges" });
      verdicts = (result && result.verdicts) || {};
      paint();
    } catch (error) {
      // 扩展没在跑、或者还没收过结论：什么都不标。
    }
  }

  let scheduled = false;
  function schedule() {
    if (scheduled) return;
    scheduled = true;
    requestAnimationFrame(() => {
      scheduled = false;
      paint();
    });
  }

  const observer = new MutationObserver(schedule);
  observer.observe(document.body, { childList: true, subtree: true });
  ctx.effect(() => () => observer.disconnect());

  const timer = setInterval(refresh, REFRESH_MS);
  ctx.effect(() => () => clearInterval(timer));

  refresh();
}
