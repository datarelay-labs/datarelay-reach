const button = document.getElementById("copy-mcp");
const endpoint = document.getElementById("mcp-address");
const result = document.getElementById("copy-status");
button.addEventListener("click", async () => {
  let copied = false;
  try {
    await navigator.clipboard.writeText(endpoint.textContent);
    copied = true;
  } catch {
    const selection = window.getSelection();
    selection.selectAllChildren(endpoint);
    try {
      copied = document.execCommand("copy");
    } catch {
      // Keep the address selected for manual copying.
    }
  }
  result.textContent = copied ? "Copied" : "Press Ctrl+C to copy the selected address";
});
button.hidden = false;
