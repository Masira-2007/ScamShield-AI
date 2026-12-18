const localHosts = new Set(["localhost", "127.0.0.1"]);
const apiBaseUrl = localHosts.has(window.location.hostname)
  ? "http://127.0.0.1:5000"
  : "https://scamshield-ai-api.vercel.app";

window.SCAMSHIELD_CONFIG = {
  apiBaseUrl,
  logoAssetAvailable: false,
  logoPath: "assets/images/scamshield-logo.png"
};
