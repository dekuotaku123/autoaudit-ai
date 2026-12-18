import { api, ApiError, request } from "@/lib/api";

function mockFetch(status: number, body: unknown, ct = "application/json") {
  const fn = vi.fn().mockResolvedValue(new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers: { "content-type": ct } }));
  vi.stubGlobal("fetch", fn);
  return fn;
}

afterEach(() => vi.unstubAllGlobals());

describe("api client", () => {
  it("sends the CSRF header and same-origin credentials on every request", async () => {
    const fn = mockFetch(200, { ok: true });
    await api.cancelAudit("abc");
    const [url, init] = fn.mock.calls[0];
    expect(url).toBe("/api/audits/abc/cancel");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("same-origin");
    expect(new Headers(init.headers).get("X-AutoAudit-CSRF")).toBe("1");
  });

  it("serialises repeated query parameters for multi-select filters", async () => {
    const fn = mockFetch(200, { items: [], total: 0, page: 1, page_size: 50 });
    await api.findings("a1", { severity: ["critical", "high"], q: "sql", include_suppressed: false });
    expect(fn.mock.calls[0][0]).toBe("/api/audits/a1/findings?severity=critical&severity=high&q=sql&include_suppressed=false");
  });

  it("sends an Idempotency-Key when creating audits", async () => {
    const fn = mockFetch(201, { id: "x" });
    await api.createAudit({ repository_id: "r", frameworks: ["soc2"], analysis_mode: "auto" }, "key-1");
    expect(new Headers(fn.mock.calls[0][1].headers).get("Idempotency-Key")).toBe("key-1");
  });

  it("surfaces server error details and validation messages", async () => {
    mockFetch(400, { detail: "branch 'x' not found" });
    await expect(request("/api/x")).rejects.toMatchObject({ status: 400, message: "branch 'x' not found" });
    mockFetch(422, { detail: [{ loc: ["body", "password"], msg: "too short", type: "x" }] });
    await expect(request("/api/x")).rejects.toThrow("password: too short");
  });

  it("does not leak raw server errors for 5xx", async () => {
    mockFetch(500, "Traceback: secret stuff", "text/plain");
    const err = (await request("/api/x").catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).not.toContain("Traceback");
  });

  it("reports network failures clearly", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));
    await expect(request("/api/x")).rejects.toMatchObject({ status: 0 });
  });
});
