// Inert syntax cases with local parameters and a reserved example URL.
function example(document, fetch, atob) {
  const label = atob("U3ludGhldGljIGV4YW1wbGUgdGV4dC4=");
  fetch("https://example.invalid/preview", { method: "POST", body: document.title });
  return label;
}
