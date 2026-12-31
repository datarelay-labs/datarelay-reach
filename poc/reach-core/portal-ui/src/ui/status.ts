type Status = { label: string; reason: string; tone?: "success" | "info" | "warning" | "critical" };
const states = new Map<string, Status>([
  ["ready", { label: "Signed in", reason: "Browser control returned", tone: "success" }],
  ["open", { label: "Not signed in", reason: "Public pages open without a sign-in", tone: "info" }],
  ["rejected_by_site", { label: "Sign-in required", reason: "The application did not accept the saved sign-in", tone: "warning" }],
  ["unreadable", { label: "Sign-in required", reason: "The saved sign-in cannot be used any more", tone: "warning" }],
  ["empty", { label: "Sign-in required", reason: "The saved sign-in cannot be used any more", tone: "warning" }],
  ["corrupt", { label: "Sign-in required", reason: "The saved sign-in cannot be used any more", tone: "warning" }],
  ["login_required", { label: "Sign-in required", reason: "Waiting for you to sign in", tone: "warning" }],
  ["expired", { label: "Session expired", reason: "The saved sign-in has expired", tone: "critical" }],
  ["none", { label: "Sign-in required", reason: "Not signed in yet" }],
  ["saved", { label: "Sign-in saved", reason: "Used when your AI client opens the application", tone: "success" }],
  ["human", { label: "You have control", reason: "Return control in the trusted viewer", tone: "warning" }],
  ["unavailable", { label: "Unavailable", reason: "The state cannot be read right now" }],
]);

export function authStatus(state: string): Status {
  return states.get(state) ?? { label: state, reason: state };
}

export function authReason(state: string) {
  return authStatus(state).reason;
}

export function needsSignIn(state: string) {
  return ["login_required", "expired", "rejected_by_site", "unreadable", "empty", "corrupt"].includes(state);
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
