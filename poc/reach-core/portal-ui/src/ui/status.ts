type Status = { label: string; reason: string; tone?: "success" | "warning" | "critical" };
const states = new Map<string, Status>([
  ["ready", { label: "Connected", reason: "Browser control returned", tone: "success" }],
  ["login_required", { label: "Waiting for sign-in", reason: "Waiting for you to sign in", tone: "warning" }],
  ["expired", { label: "Sign-in expired", reason: "Saved sign-in expired", tone: "critical" }],
  ["none", { label: "Not signed in", reason: "No saved sign-in" }],
  ["saved", { label: "Saved sign-in", reason: "Saved sign-in, account not verified" }],
  ["human", { label: "Human control", reason: "You hold control in the trusted viewer" }],
  ["unavailable", { label: "Unavailable", reason: "Status unavailable right now" }],
]);

export function authStatus(state: string): Status {
  return states.get(state) ?? { label: state, reason: state };
}

export function authReason(state: string) {
  return authStatus(state).reason;
}

export function needsSignIn(state: string) {
  return state === "login_required" || state === "expired";
}

export function desktopSignIn(state: string) {
  switch (state) {
    case "none": return "Not signed in";
    case "disconnected": return "Disconnected";
    case "connecting": return "Connecting";
    default: return state;
  }
}

export function desktopControl(control: string) {
  switch (control) {
    case "none": return "No one has control";
    case "ai": return "AI has control";
    case "human": return "Human has control";
    default: return control;
  }
}

export function desktopLogin(login?: string) {
  switch (login) {
    case "link_pending": return "Sign-in link issued, not opened yet";
    case "form_open": return "Sign-in page is open";
    default: return login;
  }
}
