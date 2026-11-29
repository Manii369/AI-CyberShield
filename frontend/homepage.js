import "@fontsource-variable/manrope";

const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

const revealElements = document.querySelectorAll("[data-reveal]");
if (!reducedMotion.matches && "IntersectionObserver" in window) {
  document.querySelector(".marketing-home")?.classList.add("reveal-enabled");
  const revealObserver = new IntersectionObserver(
    (entries, observer) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      }
    },
    { threshold: 0.12, rootMargin: "0px 0px -36px 0px" },
  );
  revealElements.forEach((element) => revealObserver.observe(element));
} else {
  revealElements.forEach((element) => element.classList.add("is-visible"));
}

const hero = document.querySelector("[data-security-core]");

async function createSecurityCore() {
  if (!hero || reducedMotion.matches) return;

  try {
    const { mountSecurityCore } = await import("./security-core.js");
    mountSecurityCore(hero);
  } catch (error) {
    console.error("The 3D security core could not load; using its static fallback.", error);
    hero.classList.add("webgl-unavailable");
  }
}

if (hero && "IntersectionObserver" in window && !reducedMotion.matches) {
  const loadObserver = new IntersectionObserver(
    ([entry], observer) => {
      if (entry.isIntersecting) {
        observer.disconnect();
        void createSecurityCore();
      }
    },
    { rootMargin: "160px 0px" },
  );
  loadObserver.observe(hero);
}
