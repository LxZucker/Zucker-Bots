const API_URL = "https://zuckerbots-api.duckdns.org:28443";

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return res.status(405).json({
      error: "Método não permitido"
    });
  }

  try {
    const mode = String(req.query?.mode || "");

    const endpoint = mode === "update-report"
      ? "/api/agent/update-report"
      : "/api/agent/heartbeat";

    const response = await fetch(`${API_URL}${endpoint}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(req.headers.authorization
          ? { Authorization: req.headers.authorization }
          : {})
      },
      body: JSON.stringify(req.body || {})
    });

    const contentType = response.headers.get("content-type") || "";

    if (contentType.includes("application/json")) {
      const data = await response.json();
      return res.status(response.status).json(data);
    }

    const data = await response.text();

    return res.status(response.status).send(data);

  } catch (error) {
    console.error("[HEARTBEAT PROXY]", error);

    return res.status(502).json({
      error: "Não foi possível conectar à API."
    });
  }
};
