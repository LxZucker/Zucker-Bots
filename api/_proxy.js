const API_URL = "https://zuckerbots-api.duckdns.org:28443";

module.exports = function proxyToMainApi(path) {
  return async (req, res) => {
    try {
      const rawUrl = String(req.url || "");
      const queryIndex = rawUrl.indexOf("?");
      const query = queryIndex >= 0 ? rawUrl.slice(queryIndex) : "";
      const headers = { "Content-Type": "application/json" };

      if (req.headers.authorization) {
        headers.Authorization = req.headers.authorization;
      }

      const options = { method: req.method, headers };
      if (!["GET", "HEAD"].includes(req.method)) {
        options.body = JSON.stringify(req.body || {});
      }

      const response = await fetch(API_URL + path + query, options);
      const type = response.headers.get("content-type") || "";
      const body = type.includes("application/json")
        ? await response.json()
        : await response.text();

      if (type) res.setHeader("Content-Type", type);
      return type.includes("application/json")
        ? res.status(response.status).json(body)
        : res.status(response.status).send(body);
    } catch (error) {
      console.error("[MAIN API PROXY]", path, error);
      return res.status(502).json({ error: "Não foi possível conectar à API." });
    }
  };
};
