const requestedApi = new URLSearchParams(window.location.search).get("api");
const localHost = ["localhost", "127.0.0.1"].includes(window.location.hostname);
const useLocalApi = requestedApi === "local" || (requestedApi !== "remote" && localHost);
const apiBaseUrl = useLocalApi
  ? "http://127.0.0.1:5000"
  : "https://scamshield-ai-api.vercel.app";

window.SCAMSHIELD_CONFIG = {
  apiBaseUrl,
  logoAssetAvailable: true,
  logoPath: "assets/images/scamshield-logo.png"
};
