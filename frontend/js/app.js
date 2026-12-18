import { checkHealth } from "./api.js";
import { initScanners } from "./scanner.js";

function initializeBrandAssets() {
  const config = window.SCAMSHIELD_CONFIG || {};
  if (config.logoAssetAvailable !== true || typeof config.logoPath !== "string") return;

  for (const slot of document.querySelectorAll("[data-logo-slot]")) {
    const logo = document.createElement("img");
    logo.className = "brand-logo";
    logo.alt = "";
    logo.decoding = "async";
    logo.src = config.logoPath;
    logo.addEventListener("error", () => logo.remove(), { once: true });
    slot.appendChild(logo);
  }
}

function initializeNavigation() {
  const toggle = document.getElementById("menu-toggle");
  const navigation = document.getElementById("primary-navigation");
  const closeMenu = () => {
    toggle.setAttribute("aria-expanded", "false");
    toggle.setAttribute("aria-label", "Open navigation menu");
    navigation.classList.remove("is-open");
  };

  toggle.addEventListener("click", () => {
    const isOpen = toggle.getAttribute("aria-expanded") === "true";
    toggle.setAttribute("aria-expanded", String(!isOpen));
    toggle.setAttribute("aria-label", isOpen ? "Open navigation menu" : "Close navigation menu");
    navigation.classList.toggle("is-open", !isOpen);
  });
  navigation.querySelectorAll("a").forEach((link) => link.addEventListener("click", closeMenu));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      const menuWasOpen = toggle.getAttribute("aria-expanded") === "true";
      closeMenu();
      if (menuWasOpen) toggle.focus();
    }
  });
  document.addEventListener("click", (event) => {
    if (!navigation.contains(event.target) && !toggle.contains(event.target)) closeMenu();
  });

  const navLinks = [...document.querySelectorAll("[data-nav-link]")];
  const sections = navLinks
    .map((link) => document.querySelector(link.getAttribute("href")))
    .filter(Boolean);
  if (!("IntersectionObserver" in window)) return;

  const observer = new IntersectionObserver((entries) => {
    const visible = entries.filter((entry) => entry.isIntersecting).sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0];
    if (!visible) return;
    for (const link of navLinks) {
      const isCurrent = link.getAttribute("href") === "#" + visible.target.id;
      if (isCurrent) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
  }, { rootMargin: "-25% 0px -60% 0px", threshold: [0, 0.15, 0.35] });
  sections.forEach((section) => observer.observe(section));
}

function initializeRevealEffects() {
  const elements = document.querySelectorAll(".reveal");
  if (!("IntersectionObserver" in window) || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    elements.forEach((element) => element.classList.add("is-visible"));
    return;
  }

  elements.forEach((element) => element.classList.add("will-reveal"));
  const observer = new IntersectionObserver((entries, currentObserver) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      entry.target.classList.add("is-visible");
      currentObserver.unobserve(entry.target);
    }
  }, { threshold: 0.12 });
  elements.forEach((element) => observer.observe(element));
}

function setServiceStatus(available) {
  const status = document.getElementById("service-status");
  const text = document.getElementById("service-status-text");
  status.classList.remove("service-status--checking", "service-status--online", "service-status--offline");
  status.classList.add(available ? "service-status--online" : "service-status--offline");
  text.textContent = available ? "Analysis service connected" : "Analysis service unavailable";
}

async function checkAnalysisService() {
  try {
    await checkHealth();
    setServiceStatus(true);
  } catch {
    setServiceStatus(false);
  }
}

window.addEventListener("scamshield:service-status", (event) => {
  setServiceStatus(event.detail?.available === true);
});

function initializeFooter() {
  document.getElementById("copyright-year").textContent = String(new Date().getFullYear());
}

initializeBrandAssets();
initializeNavigation();
initializeRevealEffects();
initializeFooter();
initScanners();
checkAnalysisService();
