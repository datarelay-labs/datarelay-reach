/** Times in the display timezone of the person. A zone the browser does not know falls back to UTC. */
export function clock(zone = "UTC") {
  const make = (timeZone: string) =>
    new Intl.DateTimeFormat("en-CA", {
      timeZone, year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23", timeZoneName: "short",
    });
  let format: Intl.DateTimeFormat;
  try {
    format = make(zone);
  } catch {
    format = make("UTC");
  }
  return (at: string | number) => {
    const time = new Date(at);
    if (Number.isNaN(time.getTime())) return String(at);
    const part = Object.fromEntries(format.formatToParts(time).map((p) => [p.type, p.value]));
    return `${part.year}-${part.month}-${part.day} ${part.hour}:${part.minute}:${part.second} ${part.timeZoneName}`;
  };
}

export function size(bytes: number) {
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes, unit = 0;
  while (value >= 1000 && unit < units.length - 1) { value /= 1000; unit++; }
  return `${unit ? value.toFixed(1) : value} ${units[unit]}`;
}
