# Reach brand assets

Reach's own symbol, kept as SVG source files. Reach passes it to the Foundation through the
product-owned `product.mark` and `AuthLayout.brandMark` props; nothing here changes a Foundation
default, the DataRelay Labs site logo or the DR initials the Foundation shows for other products.

| File | Use |
| --- | --- |
| `reach-symbol.svg` | The portfolio mark of DataRelay Reach: a teal browser window with a pointer, geometry and stroke taken from the Reach card of the DataRelay Labs portfolio ("Four Layers. One Vision."). Bundled into `portal.js` as a data URL for the sidebar and sign-in mark. Teal `#2dd4bf`; `#0d9488` on a light page so it keeps 3:1 contrast. |
| `reach-favicon.svg` | The tab icon, simplified so the pointer stays readable at 16 px: dark tile, thicker window frame, no dots or text lines, larger filled pointer. Copied to `dist/` by `build.mjs` and served at `/native-login/member/assets/reach-favicon.svg`. |

Keep the favicon free of `<style>` and scripts: it is served with the portal's strict policy.
Change a colour or shape here, then run `npm run build` so `dist/` stays in step.
