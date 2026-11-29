// Human-facing input only; never accept login secrets or print raw account data.
export function validUiIdentifier(value) {
  return typeof value==="string" && value.length>0 && value.length<=256 &&
    !/[\s/\x00-\x1f\x7f]/u.test(value);
}
export async function askUiIdentifier(ui, tell=console.log) {
  for(let i=0;i<3;i++){
    const value=(await ui.question("UI username or email (e.g. admin; Enter to skip): ")).trim();
    if(!value) return null;
    if(validUiIdentifier(value)) return value;
    tell("Enter ONE username OR email, not a slash-separated list. No user_id, password or OTP.");
  }
  tell("Identity comparison skipped after invalid input. Other read/logout checks continue.");
  return null;
}
