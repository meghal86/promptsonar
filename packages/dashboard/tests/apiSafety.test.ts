import { afterEach, describe, expect, it, vi } from "vitest";

const from = vi.fn(() => { throw new Error("the database must not be touched"); });
vi.mock("@/lib/supabase", () => ({ supabase: { from } }));
vi.mock("../src/lib/supabase", () => ({ supabase: { from } }));

const event = JSON.stringify({ type: "checkout.session.completed", data: { object: { client_reference_id: "org_1", metadata: { plan: "enterprise" } } } });
const post = (headers: Record<string, string> = {}) => new Request("http://localhost/api/webhooks/stripe", { method: "POST", body: event, headers });

afterEach(() => { vi.unstubAllEnvs(); vi.resetModules(); from.mockClear(); });

describe("Stripe webhook accepts only signed events", () => {
  it("refuses when no webhook secret is configured", async () => {
    vi.stubEnv("STRIPE_WEBHOOK_SECRET", "");
    const { POST } = await import("../src/app/api/webhooks/stripe/route");
    expect((await POST(post())).status).toBe(503);
    expect(from).not.toHaveBeenCalled();
  });

  it("refuses unsigned and wrongly signed events", async () => {
    vi.stubEnv("STRIPE_WEBHOOK_SECRET", "whsec_unit");
    const { POST } = await import("../src/app/api/webhooks/stripe/route");
    expect((await POST(post())).status).toBe(400);
    expect((await POST(post({ "stripe-signature": "t=1,v1=00" }))).status).toBe(400);
    expect(from).not.toHaveBeenCalled();
  });
});

describe("saved scans are never served without accounts", () => {
  it("risk list and lineage do not read the database, even when one is configured", async () => {
    vi.stubEnv("NEXT_PUBLIC_SUPABASE_URL", "https://db.example.test");
    const risk = await import("../src/app/api/risk-registry/route");
    const lineage = await import("../src/app/api/lineage/[prompt_id]/route");
    expect((await (await risk.GET()).json()).incidents).toEqual([]);
    expect((await (await lineage.GET(new Request("http://localhost"), { params: Promise.resolve({ prompt_id: "x" }) })).json()).history).toEqual([]);
    expect(from).not.toHaveBeenCalled();
  });
});
