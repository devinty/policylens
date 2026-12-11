const severity = document.querySelector("#finding-severity");
const findingCount = document.querySelector("#finding-count");
const findings = document.querySelectorAll("#finding-list [data-severity]");
const total = Array.from(findings).reduce((sum, finding) => sum + Number(finding.dataset.matchCount), 0);
const numberFormat = new Intl.NumberFormat(document.documentElement.lang);

function filterFindings() {
  let visible = 0;
  for (const finding of findings) {
    const matches = !severity.value || finding.dataset.severity === severity.value;
    finding.hidden = !matches;
    if (matches) visible += Number(finding.dataset.matchCount);
  }
  findingCount.textContent = `Showing ${numberFormat.format(visible)} of ${numberFormat.format(total)} findings.`;
}

severity.addEventListener("change", filterFindings);
filterFindings();
document.querySelector("#findings-tools").hidden = false;

if (navigator.clipboard?.writeText) {
  for (const actions of document.querySelectorAll(".example-actions")) {
    const code = actions.closest("details").querySelector("code");
    const button = actions.querySelector("button");
    const status = actions.querySelector('[role="status"]');
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(code.textContent);
        status.textContent = "Example copied.";
      } catch {
        status.textContent = "Clipboard unavailable. Select the example text to copy it.";
      }
    });
    actions.hidden = false;
  }
}
