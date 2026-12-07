const demoPolicies = JSON.parse(document.querySelector("#demo-policies").textContent);
const demoSelect = document.querySelector("#demo-policy");
const description = document.querySelector("#demo-description");
const policyEditor = document.querySelector("#policy");
const upload = document.querySelector("#policy-file");

demoSelect.addEventListener("change", () => {
  const sample = demoPolicies[demoSelect.value];
  description.textContent = sample?.description ?? "";
  if (sample) {
    policyEditor.value = sample.policy;
    upload.value = "";
  }
});

policyEditor.addEventListener("input", () => {
  demoSelect.value = "";
  description.textContent = "";
});

document.querySelector("#demo-picker").hidden = false;
