// Add a pause button and one button per scene to the animated request diagram of the home page.
function controlRequestFlow(flow) {
  const icons = { pause: "M14 19h4V5h-4M6 19h4V5H6z", play: "M8 5.14v14l11-7z" };
  const steps = JSON.parse(flow.querySelector("svg").dataset.steps);
  const animations = () => flow.getAnimations({ subtree: true }).filter((animation) => animation.animationName?.startsWith("rf-"));
  const seek = (time) => animations().forEach((animation) => { animation.currentTime = time; });

  const controls = document.createElement("div");
  controls.className = "cs-flow__controls";
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "cs-flow__toggle";
  const pause = (paused) => {
    flow.classList.toggle("cs-flow--paused", paused);
    toggle.setAttribute("aria-label", paused ? "Play the animation" : "Pause the animation");
    toggle.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${paused ? icons.play : icons.pause}"/></svg>`;
  };
  toggle.addEventListener("click", () => pause(!flow.classList.contains("cs-flow--paused")));

  const buttons = steps.map(({ label, at }) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "cs-flow__step";
    button.textContent = label;
    button.addEventListener("click", () => { seek(at * 1000 + 200); pause(false); update(); });
    return button;
  });

  function update() {
    const [animation] = animations();
    if (!animation) return;
    const { duration } = animation.effect.getTiming();
    const time = animation.currentTime % duration;
    buttons.forEach((button, i) => {
      const start = steps[i].at * 1000;
      const end = i + 1 < steps.length ? steps[i + 1].at * 1000 : duration;
      button.style.setProperty("--cs-progress", Math.min(Math.max((time - start) / (end - start), 0), 1));
      if (time >= start && time < end) button.setAttribute("aria-current", "step");
      else button.removeAttribute("aria-current");
    });
  }

  pause(false);
  controls.append(toggle, ...buttons);
  flow.append(controls);
  flow.classList.add("cs-flow--ready");
  setInterval(update, 100);
  new IntersectionObserver((entries, observer) => {
    if (entries.some((entry) => entry.isIntersecting)) { seek(0); observer.disconnect(); }
  }, { threshold: 0.4 }).observe(flow);
}

if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
  document.querySelectorAll(".cs-flow").forEach(controlRequestFlow);
}
