// How the address a page landed on relates to the one an action asked for (C32).
//   "same":      the same document address (query parameters in any order);
//   "extended":  the same page path with every asked parameter kept and only parameters (or a fragment) added, as an
//                application adds defaults;
//   "child":     a path below the asked one with the asked parameters kept: a parent route that the application sends to
//                its default child (a menu entry whose page opens on its first tab). The asked path is never the site's
//                root, because every page is below the root;
//   "rewritten": the same page path with parameters renamed or dropped;
//   "other":     another origin or an unrelated path.
export function sameAddress(left, right) {
  try {
    const a = new URL(left), b = new URL(right);
    const key = url => JSON.stringify([...url.searchParams].map(pair => JSON.stringify(pair)).sort());
    return a.origin === b.origin && a.pathname === b.pathname && a.hash === b.hash && key(a) === key(b);
  } catch { return false; }
}

const keeps = (a, b) => [...b.searchParams].every(([name, value]) => a.searchParams.getAll(name).includes(value));

export function relateAddresses(landed, target) {
  try {
    const a = new URL(landed), b = new URL(target);
    if (a.origin !== b.origin) return "other";
    if (a.pathname !== b.pathname) {
      const base = b.pathname.replace(/\/+$/u, "");
      return base !== "" && a.pathname.startsWith(base + "/") && keeps(a, b) && (a.hash === b.hash || !b.hash)
        ? "child" : "other";
    }
    if (sameAddress(landed, target)) return "same";
    return keeps(a, b) && (a.hash === b.hash || !b.hash) ? "extended" : "rewritten";
  } catch { return "other"; }
}
