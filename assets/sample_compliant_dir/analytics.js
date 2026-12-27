// Consent-gated analytics initialization over HTTPS.
function initMetrics(userConsent) {
  if (userConsent.hasConsent("analytics")) {
    const endpoint = "https://analytics.example.org/collect";
    gtag("config", "G-EXAMPLE", { transport_url: endpoint });
  }
}
