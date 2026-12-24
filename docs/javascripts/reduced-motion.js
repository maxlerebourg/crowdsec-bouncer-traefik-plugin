// Render Mermaid flowcharts without their edge animations for visitors who ask for reduced motion.
if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
  for (const code of document.querySelectorAll("pre.mermaid > code")) {
    code.textContent = code.textContent.replace(/^\s*\w+@\{\s*animat(e|ion):[^}]*\}\s*$/gm, "");
  }
}
