import { expect, it } from "vitest";
import { limiterName } from "../src/ip-key";

it("counts an IPv4 address on its own", () => {
  expect(limiterName("198.51.100.7")).toBe("ip:198.51.100.7");
  expect(limiterName("198.51.100.8")).not.toBe(limiterName("198.51.100.7"));
});

it("counts every address of one IPv6 /64 together", () => {
  const first = limiterName("2001:db8:1:2:aaaa:bbbb:cccc:dddd");
  expect(first).toBe("ip:2001:db8:1:2::/64");
  expect(limiterName("2001:db8:1:2::1")).toBe(first);
  expect(limiterName("2001:DB8:0001:0002:0:0:0:9")).toBe(first);
  expect(limiterName("2001:db8:1:2:ffff:ffff:ffff:ffff%eth0")).toBe(first);
});

it("counts another /64 apart", () => {
  expect(limiterName("2001:db8:1:3::1")).toBe("ip:2001:db8:1:3::/64");
  expect(limiterName("2001:db8::1")).toBe("ip:2001:db8:0:0::/64");
  expect(limiterName("::1")).toBe("ip:0:0:0:0::/64");
  expect(limiterName("2001:db8:1::")).toBe("ip:2001:db8:1:0::/64");
});

it("counts an IPv4 address written as IPv6 as that IPv4 address", () => {
  expect(limiterName("::ffff:198.51.100.7")).toBe("ip:198.51.100.7");
  expect(limiterName("::FFFF:198.51.100.7")).toBe("ip:198.51.100.7");
  expect(limiterName("0:0:0:0:0:ffff:198.51.100.7")).toBe("ip:198.51.100.7");
});

it("keeps a missing address and one it cannot read as they were counted before", () => {
  expect(limiterName(null)).toBe("ip:unknown");
  expect(limiterName("")).toBe("ip:unknown");
  expect(limiterName("not-an-address")).toBe("ip:not-an-address");
  expect(limiterName("1:2:3")).toBe("ip:1:2:3");
  expect(limiterName("2001:db8::1::2")).toBe("ip:2001:db8::1::2");
  expect(limiterName("2001:db8:1:2:3:4:5:6:7")).toBe("ip:2001:db8:1:2:3:4:5:6:7");
  expect(limiterName("2001:db8:xyz::1")).toBe("ip:2001:db8:xyz::1");
});
