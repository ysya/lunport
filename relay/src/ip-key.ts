const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const GROUP = /^[0-9a-f]{1,4}$/;

/** The eight groups of an IPv6 address, or null for text that is not one. A dotted IPv4 tail fills the last two groups. */
function groups(address: string): string[] | null {
  const halves = address.split("::");
  if (halves.length > 2) return null;
  const split = (half: string) => (half ? half.split(":") : []);
  const expand = (parts: string[]) =>
    parts.flatMap((part, at) =>
      at === parts.length - 1 && IPV4.test(part) ? ["v4", "v4"] : [part],
    );
  const head = expand(split(halves[0]));
  if (halves.length === 1) return head.length === 8 ? head : null;
  // The head ends at the gap, so a dotted tail can only close the second half.
  if (head.includes("v4")) return null;
  const tail = expand(split(halves[1]));
  const gap = 8 - head.length - tail.length;
  return gap < 1 ? null : [...head, ...Array<string>(gap).fill("0"), ...tail];
}

/**
 * The rate limiter a client address is counted in. An IPv4 address is counted on its own. An IPv6 address is counted with
 * the rest of its /64, the block one subscriber holds, so moving between its addresses does not start a fresh allowance.
 * An IPv4 address written as IPv6 is counted as that IPv4 address. Text that is not an address is counted as it is.
 */
export function limiterName(address: string | null): string {
  const text = (address ?? "").trim().toLowerCase().split("%")[0];
  if (!text) return "ip:unknown";
  const parts = text.includes(":") ? groups(text) : null;
  if (!parts) return "ip:" + text;
  const dotted = text.slice(text.lastIndexOf(":") + 1);
  const mapped =
    parts[6] === "v4" &&
    parts.slice(0, 5).every((part) => GROUP.test(part) && parseInt(part, 16) === 0) &&
    parts[5] === "ffff";
  if (mapped) return "ip:" + dotted;
  const prefix = parts.slice(0, 4);
  if (!parts.every((part) => part === "v4" || GROUP.test(part)) || prefix.includes("v4"))
    return "ip:" + text;
  return "ip:" + prefix.map((part) => parseInt(part, 16).toString(16)).join(":") + "::/64";
}
