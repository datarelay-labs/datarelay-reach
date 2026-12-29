let own = "UTC";
/** The timezone the person reads times in, from the page's model. Every page shows its times with it. */
export function setZone(zone: string | undefined) {
  own = zone ?? "UTC";
}

/** That timezone, or UTC when this browser does not know it. */
export function zone() {
  try {
    return new Intl.DateTimeFormat("en", { timeZone: own }).resolvedOptions().timeZone;
  } catch {
    return "UTC";
  }
}

/** Times in the display timezone of the person. A zone the browser does not know falls back to UTC. */
export function clock(zone = own) {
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
  return (at: string | number | null | undefined) => {
    // What was not recorded is not the first of January 1970.
    if (!at) return "Unknown";
    const time = new Date(at);
    if (Number.isNaN(time.getTime())) return String(at);
    const part = Object.fromEntries(format.formatToParts(time).map((p) => [p.type, p.value]));
    return `${part.year}-${part.month}-${part.day} ${part.hour}:${part.minute}:${part.second} ${part.timeZoneName}`;
  };
}

/** A line of the server with its times the way the person reads them. */
export function timed(line: string) {
  return line.replace(/\b\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z/g, (at) => clock()(at));
}

export function size(bytes: number) {
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes, unit = 0;
  while (value >= 1000 && unit < units.length - 1) { value /= 1000; unit++; }
  return `${unit ? value.toFixed(1) : value} ${units[unit]}`;
}
