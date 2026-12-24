// Let long option names in tables and the table of contents wrap between their camelCase words.
function breakCamelCase() {
  for (const code of document.querySelectorAll(".md-nav--secondary .md-nav__link code, .md-typeset table code")) {
    if (code.children.length > 0) continue;
    const words = code.textContent.split(/(?<=[a-z])(?=[A-Z])/);
    code.replaceChildren(...words.flatMap((word, i) => (i ? [document.createElement("wbr"), word] : [word])));
  }
}

if (typeof document$ !== "undefined") {
  document$.subscribe(breakCamelCase);
} else {
  breakCamelCase();
}
