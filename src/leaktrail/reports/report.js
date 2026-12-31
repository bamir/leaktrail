
"use strict";
const form = document.getElementById("filters");
if (form) {
  const cards = [...document.querySelectorAll("article")];
  // The fix steps are left out, because they mention passwords and keys everywhere.
  const texts = cards.map((card) =>
    [...card.querySelectorAll("[data-search]")]
      .map((part) => part.textContent).join("\n").toLowerCase());
  const search = document.getElementById("search");
  const update = () => {
    const words = search.value.trim().toLowerCase();
    const chosen = {};
    for (const name of ["kind", "severity", "status", "files", "confidence"]) {
      const boxes = form.querySelectorAll(`input[name="${name}"]:checked`);
      chosen[name] = new Set([...boxes].map((box) => box.value));
    }
    let shown = 0;
    cards.forEach((card, index) => {
      const visible = texts[index].includes(words) &&
        Object.keys(chosen).every((name) => chosen[name].has(card.dataset[name]));
      card.hidden = !visible;
      shown += visible;
    });
    document.getElementById("shown").textContent =
      `Showing ${shown} of ${cards.length} findings.`;
  };
  form.addEventListener("input", update);
  form.addEventListener("submit", (event) => event.preventDefault());
  form.hidden = false;
  update();
}
