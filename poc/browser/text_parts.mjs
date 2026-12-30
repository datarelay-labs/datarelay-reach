// The viewer embeds this function in both page scripts.
export function textParts(text,limit) {
  if (/\p{Surrogate}/u.test(text)) return null;
  const parts = [];
  let part = "", count = 0;
  for (const {segment} of new Intl.Segmenter(undefined,{granularity:"grapheme"}).segment(text)) {
    const n = Array.from(segment).length;
    if (n > limit) return null;
    if (count + n > limit) {
      parts.push(part);
      part = "";
      count = 0;
    }
    part += segment;
    count += n;
  }
  if (part) parts.push(part);
  return parts;
}
