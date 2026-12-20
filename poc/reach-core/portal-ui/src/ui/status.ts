const reasons = new Map([
  ["login_required", "Waiting for you to sign in"],
  ["expired", "Saved sign-in expired"],
  ["none", "Not signed in"],
  ["saved", "Saved sign-in, account not verified"],
  ["human", "You hold control in the trusted viewer"],
  ["unavailable", "Status unavailable right now"],
  ["ready", "Signed in"],
]);

export function authReason(state: string) {
  return reasons.get(state) ?? state;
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
