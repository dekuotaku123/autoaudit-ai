(function () {
  try {
    var t = localStorage.getItem("autoaudit-theme");
    if (t === "dark" || (!t && window.matchMedia("(prefers-color-scheme: dark)").matches)) document.documentElement.classList.add("dark");
  } catch (e) {}
})();
