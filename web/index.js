// 在「下载软件」里补两样东西：
// 1. 每张社区包的卡片上一枚审查标签（安全 / 谨慎 / 风险），跟在「官方 / 社区」那一排后面；
// 2. 卡片上方一排：全选、审查勾选、审查全部。
// 结论和「审查」动作都走本包扩展登记的 badges / review 方法。

const LABELS = { low: ["安全", "safe"], medium: ["谨慎", "caution"], high: ["风险", "risky"] };
const REFRESH_MS = 20000;

export function apply(ctx) {
  let verdicts = {};
  let community = new Set();
  let selected = new Set();
  let starting = false;
  let language = "zh";
  try {
    const locale = (document.documentElement.lang || navigator.language || "zh").toLowerCase();
    language = locale.startsWith("en") ? "en" : "zh";
  } catch (error) {
    language = "zh";
  }
  const t = (zh, en) => (language === "en" ? en : zh);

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

  function barOf() {
    const grid = document.querySelector(".mk-grid");
    if (!grid) return null;
    let bar = document.querySelector(".mpv-bar");
    if (!bar) {
      bar = document.createElement("div");
      bar.className = "mpv-bar";
      bar.innerHTML = `
        <label class="mpv-all"><input type="checkbox"><span></span></label>
        <span class="mpv-count"></span>
        <button type="button" class="mpv-btn mpv-picked"></button>
        <button type="button" class="mpv-btn mpv-all-btn"></button>
        <span class="mpv-status"></span>`;
      bar.querySelector(".mpv-all span").textContent = t("全选社区包", "Select all community");
      bar.querySelector(".mpv-picked").textContent = t("审查勾选", "Review checked");
      bar.querySelector(".mpv-all-btn").textContent = t("审查全部", "Review all");
      bar.querySelector(".mpv-all input").addEventListener("change", (event) => {
        const box = event.target;
        if (box.checked) {
          for (const id of community) selected.add(id);
        } else {
          selected.clear();
        }
        paint();
      });
      bar.querySelector(".mpv-picked").addEventListener("click", () => {
        review([...selected].filter((id) => community.has(id)));
      });
      bar.querySelector(".mpv-all-btn").addEventListener("click", () => {
        review([...community]);
      });
    }
    if (bar.nextElementSibling !== grid) grid.parentNode.insertBefore(bar, grid);
    return bar;
  }

  function review(ids) {
    ids = [...new Set(ids)].filter((id) => community.has(id)).slice(0, 30);
    if (!ids.length || starting) return;
    starting = true;
    paintBar();
    ctx.core
      .request("package.call", { package: ctx.id, method: "review", params: { packages: ids } })
      .then((result) => {
        const n = (result && result.started) || ids.length;
        setStatus(t(`已开始审查 ${n} 个，标签会陆续更新`, `Started reviewing ${n}, tags will update`));
      })
      .catch(() => setStatus(t("审查没能启动，扩展可能没在跑", "Could not start the review; the extension may be stopped")))
      .finally(() => {
        starting = false;
        paintBar();
      });
  }

  function setStatus(text) {
    const bar = document.querySelector(".mpv-bar");
    const slot = bar && bar.querySelector(".mpv-status");
    if (slot) slot.textContent = text;
  }

  function paintBar() {
    const bar = barOf();
    if (!bar) return;
    const picked = [...selected].filter((id) => community.has(id));
    bar.querySelector(".mpv-count").textContent = t(`已选 ${picked.length} 个`, `${picked.length} checked`);
    const all = bar.querySelector(".mpv-all input");
    all.checked = community.size > 0 && picked.length === community.size;
    all.indeterminate = picked.length > 0 && picked.length < community.size;
    const pickedBtn = bar.querySelector(".mpv-picked");
    pickedBtn.disabled = starting || picked.length === 0;
    bar.querySelector(".mpv-all-btn").disabled = starting || community.size === 0;
  }

  function paintCards() {
    for (const card of document.querySelectorAll("[data-mk-card]")) {
      const id = card.getAttribute("data-mk-card");
      if (!id) continue;
      const tags = card.querySelector(".mk-tags");
      if (tags) {
        const existing = tags.querySelector(".mpv-tag");
        const badge = badgeFor(id);
        if (!badge) {
          if (existing) existing.remove();
        } else if (!existing) {
          tags.appendChild(badge);
        } else if (existing.className !== badge.className || existing.textContent !== badge.textContent) {
          existing.replaceWith(badge);
        }
      }
      const foot = card.querySelector(".mk-card-foot");
      if (!foot) continue;
      let pick = foot.querySelector(".mpv-pick");
      if (!community.has(id)) {
        if (pick) pick.remove();
        continue;
      }
      if (!pick) {
        pick = document.createElement("label");
        pick.className = "mpv-pick";
        const box = document.createElement("input");
        box.type = "checkbox";
        pick.addEventListener("click", (event) => event.stopPropagation());
        box.addEventListener("change", () => {
          if (box.checked) selected.add(id);
          else selected.delete(id);
          paintBar();
        });
        pick.append(box);
        foot.prepend(pick);
      }
      const box = pick.querySelector("input");
      box.checked = selected.has(id);
    }
  }

  function paint() {
    paintCards();
    paintBar();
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

  async function refresh() {
    try {
      const result = await ctx.core.request("package.call", { package: ctx.id, method: "badges" });
      verdicts = (result && result.verdicts) || {};
      community = new Set((result && result.community) || []);
      paint();
    } catch (error) {
      // 扩展没在跑：什么都不标，也不给按钮。
    }
  }

  const observer = new MutationObserver(schedule);
  observer.observe(document.body, { childList: true, subtree: true });
  ctx.effect(() => () => observer.disconnect());

  const timer = setInterval(refresh, REFRESH_MS);
  ctx.effect(() => () => clearInterval(timer));

  refresh();
}
