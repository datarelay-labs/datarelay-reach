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
    // Parameters in any order, but the values of one repeated name in the order that was asked.
    const key = url => JSON.stringify([...new Set(url.searchParams.keys())].sort().map(name => [name, url.searchParams.getAll(name)]));
    return a.origin === b.origin && a.pathname === b.pathname && a.hash === b.hash && key(a) === key(b);
  } catch { return false; }
}

// Every value that was asked for is still there, as often and, for one name, in the same order.
const keeps = (a, b) => [...new Set(b.searchParams.keys())].every(name => {
  const wanted = b.searchParams.getAll(name);
  let found = 0;
  for (const value of a.searchParams.getAll(name)) if (found < wanted.length && value === wanted[found]) found++;
  return found === wanted.length;
});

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
