const tokenField = document.querySelector("[data-fragment-token]");
if (tokenField && window.location.hash.length > 1) {
  tokenField.value = window.location.hash.slice(1);
  window.history.replaceState(null, "", window.location.pathname);
}
