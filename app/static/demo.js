const demoPolicies = JSON.parse(document.querySelector("#demo-policies").textContent);
const demoSelect = document.querySelector("#demo-policy");
const description = document.querySelector("#demo-description");
const policyEditor = document.querySelector("#policy");
const upload = document.querySelector("#policy-file");
const policySize = document.querySelector("#policy-size");
const policyStatus = document.querySelector("#policy-status");
const maxBytes = Number(policySize.dataset.maxBytes);
const utf8 = new TextEncoder();
const numberFormat = new Intl.NumberFormat(document.documentElement.lang);

function submittedTextSize() {
  // A native form submission serializes textarea line endings as CRLF.
  return utf8.encode(policyEditor.value.replace(/\r\n|\r|\n/g, "\r\n")).length;
}

function updatePolicySize() {
  const bytes = submittedTextSize();
  const overLimit = bytes > maxBytes;
  const size = numberFormat.format(bytes);
  policySize.textContent = overLimit ? `${size} B · exceeds the policy size limit` : `${size} B`;
  policySize.toggleAttribute("data-error", overLimit);
}

function showStatus(message, field) {
  policyStatus.textContent = message;
  policyStatus.toggleAttribute("data-error", Boolean(field));
  for (const input of [policyEditor, upload]) {
    if (input === field) input.setAttribute("aria-invalid", "true");
    else input.removeAttribute("aria-invalid");
  }
}

function checkPastedJson() {
  if (!policyEditor.value.trim()) return "Paste JSON to check its syntax.";
  if (submittedTextSize() > maxBytes) return `Pasted JSON exceeds the ${maxBytes / 1024} KiB limit.`;
  try {
    JSON.parse(policyEditor.value);
  } catch {
    return "Invalid JSON syntax. Check the brackets, quotes, and commas.";
  }
  return "";
}

demoSelect.addEventListener("change", () => {
  const sample = demoPolicies[demoSelect.value];
  description.textContent = sample?.description ?? "";
  if (sample) {
    policyEditor.value = sample.policy;
    upload.value = "";
    updatePolicySize();
    showStatus("");
  }
});

policyEditor.addEventListener("input", () => {
  updatePolicySize();
  demoSelect.value = "";
  description.textContent = "";
  showStatus("");
});

upload.addEventListener("change", () => showStatus(""));

document.querySelector("#check-json").addEventListener("click", () => {
  const error = checkPastedJson();
  showStatus(error || "JSON syntax is valid. Analyze the policy to check its IAM permissions.", error ? policyEditor : null);
});

policyEditor.form.addEventListener("submit", (event) => {
  const hasText = Boolean(policyEditor.value.trim());
  const file = upload.files[0];
  let error;
  let field;
  if (hasText === Boolean(file)) {
    error = file ? "Remove the file or clear the pasted JSON before analyzing." : "Paste JSON or upload one file.";
    field = file ? upload : policyEditor;
  } else if (file && file.size > maxBytes) {
    error = `The selected file exceeds the ${maxBytes / 1024} KiB limit.`;
    field = upload;
  } else if (hasText) {
    error = checkPastedJson();
    field = policyEditor;
  }

  if (error) {
    event.preventDefault();
    showStatus(error, field);
    field.focus();
  }
});

document.querySelector("#demo-picker").hidden = false;
document.querySelector("#policy-tools").hidden = false;
updatePolicySize();
policySize.hidden = false;
