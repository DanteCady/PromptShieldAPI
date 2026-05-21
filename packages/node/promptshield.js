/**
 * Official PromptShield Node client (minimal).
 */
export class PromptShieldClient {
  constructor(baseUrl, apiKey, { timeout = 30000 } = {}) {
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.apiKey = apiKey;
    this.timeout = timeout;
  }

  async scan(prompt, options = {}) {
    const res = await fetch(`${this.baseUrl}/v1/scan`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": this.apiKey,
      },
      body: JSON.stringify({ prompt, ...options }),
      signal: AbortSignal.timeout(this.timeout),
    });
    if (!res.ok) throw new Error(`Scan failed: ${res.status}`);
    return res.json();
  }

  shouldBlock(result) {
    return result.decision === "block";
  }
}
