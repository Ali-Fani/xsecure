// SPDX-License-Identifier: MIT

import { describe, expect, it } from "vitest";
import { isIpOrCidr, parseRules, planRules } from "./rule-parser";
import { insertLines, removeLines } from "./split-helpers";

const one = (input: string, subdomains = true) => {
  const all = parseRules(input, subdomains);
  expect(all).toHaveLength(1);
  return all[0].rule ?? all[0].error;
};
const ip = (v: string) => ({ kind: "ip", ip: v });
const domain = (d: object) => ({ kind: "domain", domain: d });

describe("parseRules", () => {
  it.each([
    ["1.2.3.4", ip("1.2.3.4")],
    ["10.0.0.0/8", ip("10.0.0.0/8")],
    ["1.2.3.4:443", ip("1.2.3.4")],
    ["::1", ip("::1")],
    ["[::1]:443", ip("::1")],
    ["[2001:db8::1]", ip("2001:db8::1")],
    ["2001:DB8::/32", ip("2001:DB8::/32")],
    ["::ffff:1.2.3.4", ip("::ffff:1.2.3.4")],
    ["example.com", domain({ Suffix: "example.com" })],
    ["*.Example.com", domain({ Suffix: "example.com" })],
    [".example.com", domain({ Suffix: "example.com" })],
    ["example.com.", domain({ Suffix: "example.com" })],
    ["example.com/", domain({ Suffix: "example.com" })],
    ["example.com:8443", domain({ Suffix: "example.com" })],
    ["localhost", domain({ Exact: "localhost" })],
    [".ir", domain({ Suffix: "ir" })],
    ["*.ir", domain({ Suffix: "ir" })],
    ["bücher.example", domain({ Suffix: "xn--bcher-kva.example" })],
    ["https://user:pa,ss@Example.com:8443/path?q=a,b", domain({ Suffix: "example.com" })],
    ["http://[::1]:80/x", ip("::1")],
    ["http://10.1.2.3/x", ip("10.1.2.3")],
    ["exact:Example.com", domain({ Exact: "example.com" })],
    ["suffix: ir", domain({ Suffix: "ir" })],
    ["keyword:ads", domain({ Keyword: "ads" })],
    ["regex:^a{1,2} b$", domain({ Regex: "^a{1,2} b$" })],
    ["regex:(?i)^ads\\.", domain({ Regex: "(?i)^ads\\." })],
  ])("reads %s", (input, expected) => {
    expect(one(input)).toEqual(expected);
  });

  it.each([
    ["256.1.1.1", "split_err_ip"],
    ["1.2.3", "split_err_ip"],
    ["01.2.3.4", "split_err_ip"],
    ["10.0.0.0/33", "split_err_ip"],
    ["::1/129", "split_err_ip"],
    ["1.2.3.4/+8", "split_err_ip"],
    ["fe80::1%eth0", "split_err_ip"],
    ["1:2:3", "split_err_ip"],
    ["[1.2.3.4]:1", "split_err_ip"],
    ["1.2.3.4:99999", "split_err_host"],
    ["user@example.com", "split_err_host"],
    ["exa_mple!.com", "split_err_host"],
    ["-a.com", "split_err_host"],
    ["a..com", "split_err_host"],
    ["*.*.com", "split_err_host"],
    ["file:///C:/x", "split_err_host"],
    ["example.com/path", "split_err_path"],
    ["exact:.ir", "split_err_exact_dot"],
    ["suffix:", "split_err_prefix"],
    ["regex:(", "split_err_regex"],
    ["regex:(?=a)", "split_err_regex"],
  ])("rejects %s", (input, error) => {
    expect(one(input)).toBe(error);
  });

  it("accepts exactly the address forms the service accepts", () => {
    for (const ok of ["0.0.0.0/0", "1.2.3.4/08", "::/0", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "1::"]) {
      expect(isIpOrCidr(ok), ok).toBe(true);
    }
    for (const bad of ["1.2.3.4/", "1:2:3:4:5:6:7::8", "1.2.3.4::", ":::", "12345::", "1::2::3"]) {
      expect(isIpOrCidr(bad), bad).toBe(false);
    }
  });

  it("splits lists and never keeps parts of a URL", () => {
    const got = parseRules("a.com,b.com  c.com، https://x.com/p?k=1,secret\nregex:a,b c");
    expect(got.map((e) => e.raw)).toEqual([
      "a.com",
      "b.com",
      "c.com",
      "https://x.com/p?k=1,secret",
      "regex:a,b c",
    ]);
    expect(got[3].rule).toEqual(domain({ Suffix: "x.com" }));
  });

  it("marks duplicates by type, ignoring case", () => {
    const plan = planRules(parseRules("EXAMPLE.com exact:example.com example.COM. 1::A 1::a"), {
      domains: [{ Suffix: "Example.com" }],
      ips: [],
    });
    expect(plan.map((e) => e.duplicate)).toEqual([true, false, true, false, true]);
  });

  it("handles a huge paste", () => {
    const text = Array.from({ length: 5000 }, (_, i) => `host${i}.example.com`).join("\n");
    const plan = planRules(parseRules(text), { domains: [], ips: [] });
    expect(plan.filter((e) => e.rule && !e.duplicate)).toHaveLength(5000);
    expect(parseRules("a".repeat(100_000))[0].error).toBe("split_err_host");
  });
});

describe("rule text editing", () => {
  it("removes and restores lines without rewriting the others", () => {
    const { text, removed } = removeLines("a\n  b  \nc", (l) => l === "b");
    expect(text).toBe("a\nc");
    expect(insertLines(text, removed, (l) => l === "c")).toBe("a\n  b  \nc");
    expect(removeLines("b\nb", (l) => l === "b", false).text).toBe("b");
  });
});
