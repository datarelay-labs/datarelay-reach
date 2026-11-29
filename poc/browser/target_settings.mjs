// Canonical HTTPS origin and independently verified public-key pin.
export function settings(target, pin = "") {
  const u = new URL(target);
  if (u.protocol !== "https:" || u.username || u.password ||
      u.pathname !== "/" || u.search || u.hash || /\s/.test(target))
    throw new Error("explicit HTTPS origin required");
  if (pin) {
    if (!/^sha256\/\/[A-Za-z0-9+/]{43}=$/.test(pin))
      throw new Error("invalid public-key pin");
    const raw = Buffer.from(pin.slice(8), "base64");
    if (raw.length !== 32 || raw.toString("base64") !== pin.slice(8))
      throw new Error("invalid public-key pin");
  }
  return {origin:u.origin,pin:pin.slice(8)};
}
