const copyButton = document.querySelector("button[data-copy-target]");
const status = document.getElementById("status");

if (copyButton && status) {
  copyButton.addEventListener("click", async () => {
    const input = document.getElementById(copyButton.dataset.copyTarget);
    if (!input) return;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(input.value);
      } else {
        input.select();
        if (!document.execCommand("copy")) throw new Error("copy failed");
      }
      status.textContent = "Share link copied.";
    } catch {
      status.textContent = "Could not copy the link. Select it and copy manually.";
    }
  });
}
