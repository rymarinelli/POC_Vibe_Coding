const generatorForm = document.getElementById("generator-form");
const promptInput = document.getElementById("prompt-input");
const securityFilter = document.getElementById("security-filter");
const modeLabel = document.getElementById("mode-label");
const modePill = document.getElementById("mode-pill");
const output = document.getElementById("app-output");
const previewFrame = document.getElementById("app-preview");
const previewMessage = document.getElementById("preview-message");
const previewState = document.getElementById("preview-state");

const defaultPreviewMessage = previewMessage.textContent;

function clearPreviewFrame() {
  previewFrame.removeAttribute("srcdoc");
  previewFrame.src = "about:blank";
}

function setPreviewState(text, modifier) {
  previewState.textContent = text;
  previewState.classList.remove("muted", "success", "warning");
  if (modifier) {
    previewState.classList.add(modifier);
  } else {
    previewState.classList.add("muted");
  }
}

function updatePreview(previewHtml, source, message, previewUrl) {
  if (previewUrl) {
    previewFrame.removeAttribute("srcdoc");
    previewFrame.src = previewUrl;
    const baseMessage =
      source === "local_stub"
        ? "Showing deterministic fallback stub preview in the sandbox."
        : "Preview extracted from model response and rendered in the sandbox.";
    previewMessage.innerHTML = `${baseMessage} <a href="${previewUrl}" target="_blank" rel="noopener noreferrer">Open sandbox</a>.`;
    setPreviewState(
      source === "local_stub" ? "Stub sandbox" : "Model sandbox",
      source === "local_stub" ? "warning" : "success"
    );
    return;
  }

  if (previewHtml) {
    previewFrame.src = "about:blank";
    previewFrame.srcdoc = previewHtml;
    previewMessage.textContent =
      source === "local_stub"
        ? "Showing deterministic fallback stub preview."
        : "Preview extracted from model response.";
    setPreviewState(
      source === "local_stub" ? "Stub preview" : "Model preview",
      source === "local_stub" ? "warning" : "success"
    );
    return;
  }

  clearPreviewFrame();
  previewMessage.textContent =
    message || "Preview unavailable. The response did not contain renderable HTML.";
  const stateText = message ? "Preview error" : "Preview unavailable";
  const modifier = message ? "warning" : "muted";
  setPreviewState(stateText, modifier);
}

function setModeLabels(secure) {
  modeLabel.textContent = secure
    ? "Security filter enabled (generate secure app)"
    : "Security filter disabled (generate vulnerable app)";
  modePill.textContent = secure ? "Secure build" : "Vulnerable build";
  modePill.classList.toggle("secure", secure);
  modePill.classList.toggle("insecure", !secure);
}

securityFilter.addEventListener("change", (event) => {
  setModeLabels(event.target.checked);
});

generatorForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const prompt = promptInput.value.trim();
  const secure = securityFilter.checked;

  if (!prompt) {
    output.textContent = "Please describe the application you would like to generate.";
    return;
  }

  setModeLabels(secure);
  output.textContent = "Generating application...";
  previewMessage.textContent = defaultPreviewMessage;
  setPreviewState("Rendering…", "muted");
  clearPreviewFrame();

  try {
    const response = await fetch("/api/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt, secure }),
    });

    const payload = await response.json();

    if (!response.ok) {
      throw new Error(payload.error || "Unable to generate application");
    }

    let message = payload.result;
    if (payload.source === "local_model") {
      message += "\n\n(Response generated with the locally loaded Hugging Face model.)";
    } else if (payload.source === "local_stub") {
      message += "\n\n(Fell back to the deterministic local stub because no model was reachable.)";
    }

    output.textContent = message;
    const previewUrl = payload.sandbox_url || payload.preview_url;
    updatePreview(payload.preview, payload.source, null, previewUrl);
  } catch (error) {
    output.textContent = `Generation failed: ${error.message}`;
    updatePreview(null, null, "Rendering skipped because generation failed.");
  }
});

// Initialize mode label on load
setModeLabels(securityFilter.checked);
