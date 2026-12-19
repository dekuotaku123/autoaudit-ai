(function () {
  try {
    // Dark is the default look; light only when the user picked it.
    if (localStorage.getItem("autoaudit-theme") !== "light") document.documentElement.classList.add("dark");
  } catch (e) {
    document.documentElement.classList.add("dark");
  }
})();
