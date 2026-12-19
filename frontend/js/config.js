const localApiRequested = new URLSearchParams(window.location.search).get("api") === "local";
const apiBaseUrl = localApiRequested
  ? "http://127.0.0.1:5000"
  : "https://scamshield-ai-api.vercel.app";

window.SCAMSHIELD_CONFIG = {
  apiBaseUrl,
  logoAssetAvailable: true,
  logoPath: "assets/images/scamshield-logo.png"
};
