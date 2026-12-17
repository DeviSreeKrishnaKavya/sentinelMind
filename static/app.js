const logsField = document.querySelector("#logs");
const charCount = document.querySelector("#char-count");
const exampleButton = document.querySelector("#example-button");

if (logsField && charCount) {
  const updateCount = () => {
    charCount.textContent = `${logsField.value.length.toLocaleString()} / 30,000 log characters`;
  };
  logsField.addEventListener("input", updateCount);
  updateCount();
}

if (exampleButton) {
  exampleButton.addEventListener("click", async () => {
    exampleButton.disabled = true;
    try {
      const response = await fetch("/api/examples", { headers: { Accept: "application/json" } });
      if (!response.ok) throw new Error("Could not load a synthetic example.");
      const examples = await response.json();
      const example = examples[Math.floor(Math.random() * examples.length)];
      document.querySelector("#description").value = example.description;
      document.querySelector("#logs").value = example.logs;
      document.querySelector("#description").focus();
      document.querySelector("#logs").dispatchEvent(new Event("input"));
    } catch (error) {
      window.alert(error.message);
    } finally {
      exampleButton.disabled = false;
    }
  });
}

document.querySelectorAll(".confirm-form").forEach((form) => {
  form.addEventListener("submit", (event) => {
    if (!window.confirm("Confirm that this outcome is analyst-verified and should be retained in Hindsight?")) {
      event.preventDefault();
    }
  });
});
