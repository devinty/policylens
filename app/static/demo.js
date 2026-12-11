const demoPolicies = JSON.parse(document.querySelector("#demo-policies").textContent);
const demoSelect = document.querySelector("#demo-policy");
const description = document.querySelector("#demo-description");
const policyEditor = document.querySelector("#policy");
const upload = document.querySelector("#policy-file");
const policySize = document.querySelector("#policy-size");
const utf8 = new TextEncoder();
const numberFormat = new Intl.NumberFormat(document.documentElement.lang);

function updatePolicySize() {
  const bytes = utf8.encode(policyEditor.value).length;
  const overLimit = bytes > Number(policySize.dataset.maxBytes);
  const size = numberFormat.format(bytes);
  policySize.textContent = overLimit
    ? `${size} B · exceeds the upload and paste limit`
    : `${size} B`;
  policySize.toggleAttribute("data-over-limit", overLimit);
}


demoSelect.addEventListener("change", () => {
  const sample = demoPolicies[demoSelect.value];
  description.textContent = sample?.description ?? "";
  if (sample) {
    policyEditor.value = sample.policy;
    upload.value = "";
    updatePolicySize();
  }
});

policyEditor.addEventListener("input", () => {
  updatePolicySize();
  demoSelect.value = "";
  description.textContent = "";
});

document.querySelector("#demo-picker").hidden = false;
updatePolicySize();
policySize.hidden = false;
