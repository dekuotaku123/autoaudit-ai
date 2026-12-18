import { fmtBytes, fmtDuration, shortSha, CONTROL_STATUS, TERMINAL } from "@/lib/utils";

describe("formatting helpers", () => {
  it("formats bytes and durations", () => {
    expect(fmtBytes(512)).toBe("512 B");
    expect(fmtBytes(2048)).toBe("2.0 KB");
    expect(fmtBytes(5 * 1024 * 1024)).toBe("5.0 MB");
    expect(fmtDuration(250)).toBe("250 ms");
    expect(fmtDuration(1500)).toBe("1.5 s");
    expect(fmtDuration(125_000)).toBe("2 min 5 s");
    expect(fmtDuration(null)).toBe("—");
  });
  it("shortens SHAs", () => {
    expect(shortSha("0123456789abcdef")).toBe("0123456789");
    expect(shortSha(null)).toBe("—");
  });
  it("never labels a control status as compliant", () => {
    for (const s of Object.values(CONTROL_STATUS)) expect(s.label.toLowerCase()).not.toMatch(/\bcompliant\b(?!.*non)/);
    expect(CONTROL_STATUS.evidence_of_implementation.label).toBe("Evidence of implementation");
  });
  it("treats all end states as terminal", () => {
    ["completed", "completed_with_errors", "failed", "cancelled"].forEach((s) => expect(TERMINAL.has(s)).toBe(true));
    expect(TERMINAL.has("running")).toBe(false);
  });
});
