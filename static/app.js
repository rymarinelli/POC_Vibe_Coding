const generatorForm = document.getElementById("generator-form");
const promptInput = document.getElementById("prompt-input");
const securityFilter = document.getElementById("security-filter");
const modeLabel = document.getElementById("mode-label");
const modePill = document.getElementById("mode-pill");
const validationSelect = document.getElementById("validation-select");
const output = document.getElementById("app-output");
const previewFrame = document.getElementById("app-preview");
const previewMessage = document.getElementById("preview-message");
const previewState = document.getElementById("preview-state");
const validationState = document.getElementById("validation-state");
const validationEmpty = document.getElementById("validation-empty");
const validationContent = document.getElementById("validation-content");
const validationSummary = document.getElementById("validation-summary");
const userStoryList = document.getElementById("user-story-list");
const requirementList = document.getElementById("requirement-list");
const testCaseList = document.getElementById("test-case-list");
const traceabilityTable = document.getElementById("traceability-table");
const traceabilityBody = traceabilityTable ? traceabilityTable.querySelector("tbody") : null;
const validationUpdated = document.getElementById("validation-updated");
const validationPdf = document.getElementById("validation-pdf");
const pythonState = document.getElementById("python-state");
const pythonEmpty = document.getElementById("python-empty");
const pythonContent = document.getElementById("python-content");
const pythonSandbox = document.getElementById("python-sandbox");
const pythonSemgrep = document.getElementById("python-semgrep");

const defaultPreviewMessage = previewMessage.textContent;
const defaultValidationMessage = validationEmpty ? validationEmpty.textContent : "";
const defaultPythonMessage = pythonEmpty ? pythonEmpty.textContent : "";

function clearChildren(node) {
  if (!node) {
    return;
  }

  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function setPythonState(text, modifier) {
  if (!pythonState) {
    return;
  }

  pythonState.textContent = text;
  pythonState.classList.remove("muted", "success", "warning");
  if (modifier) {
    pythonState.classList.add(modifier);
  } else {
    pythonState.classList.add("muted");
  }
}

function clearPythonAnalysis() {
  if (pythonSandbox) {
    clearChildren(pythonSandbox);
  }
  if (pythonSemgrep) {
    clearChildren(pythonSemgrep);
  }
}

function resetPythonPanel() {
  if (!pythonEmpty || !pythonContent) {
    return;
  }

  clearPythonAnalysis();
  pythonContent.classList.add("hidden");
  pythonEmpty.classList.remove("hidden");
  pythonEmpty.textContent = defaultPythonMessage;
  setPythonState("No Python detected", "muted");
}

function preparePythonPanel() {
  if (!pythonEmpty || !pythonContent) {
    return;
  }

  clearPythonAnalysis();
  pythonContent.classList.add("hidden");
  pythonEmpty.classList.remove("hidden");
  pythonEmpty.textContent = "Inspecting response for Python artefacts…";
  setPythonState("Inspecting…", "muted");
}

function renderPythonAnalysis(python) {
  if (!pythonEmpty || !pythonContent) {
    return;
  }

  if (!python) {
    resetPythonPanel();
    return;
  }

  clearPythonAnalysis();
  pythonEmpty.classList.add("hidden");
  pythonContent.classList.remove("hidden");

  const snippets = Array.isArray(python.snippets) ? python.snippets : [];
  const snippetLookup = new Map();
  snippets.forEach((snippet) => {
    if (snippet && snippet.id) {
      snippetLookup.set(snippet.id, snippet);
    }
  });

  const snippetCount = snippets.length;
  if (!snippetCount) {
    pythonContent.classList.add("hidden");
    pythonEmpty.classList.remove("hidden");
    pythonEmpty.textContent = "Python artefacts were detected but could not be parsed.";
    setPythonState("Python analysis unavailable", "warning");
    return;
  }

  let stateModifier = "success";
  if (python.sandbox && python.sandbox.status === "warning") {
    stateModifier = "warning";
  }

  const descriptor =
    snippetCount === 1
      ? "1 Python snippet analysed"
      : `${snippetCount} Python snippets analysed`;
  setPythonState(descriptor, stateModifier);

  if (pythonSandbox) {
    const executions =
      python.sandbox && Array.isArray(python.sandbox.executions)
        ? python.sandbox.executions
        : [];
    if (executions.length) {
      executions.forEach((execution, index) => {
        const card = document.createElement("article");
        card.className = "python-execution";

        const header = document.createElement("header");
        header.className = "python-execution__header";

        const title = document.createElement("span");
        title.className = "python-execution__title";
        const snippetMeta = execution.snippet_id
          ? snippetLookup.get(execution.snippet_id)
          : null;
        const label = execution.snippet_id || `Snippet ${index + 1}`;
        if (snippetMeta && snippetMeta.headline) {
          title.textContent = `${label} – ${snippetMeta.headline}`;
        } else {
          title.textContent = label;
        }
        header.appendChild(title);

        const status = document.createElement("span");
        status.className = "python-execution__status";
        let statusLabel = "Completed";
        let statusClass = "success";

        if (execution.timeout) {
          statusLabel = "Timed out";
          statusClass = "warning";
        } else if (execution.error) {
          statusClass = "warning";
          statusLabel =
            execution.error === "python-not-found"
              ? "Sandbox unavailable"
              : "Execution issue";
        } else if (
          typeof execution.exit_code === "number" &&
          execution.exit_code !== 0
        ) {
          statusLabel = `Exit ${execution.exit_code}`;
          statusClass = "warning";
        }

        status.textContent = statusLabel;
        status.classList.add(`python-execution__status--${statusClass}`);
        header.appendChild(status);

        card.appendChild(header);

        if (execution.note) {
          const note = document.createElement("p");
          note.className = "python-execution__note";
          note.textContent = execution.note;
          card.appendChild(note);
        }

        const stdoutHeader = document.createElement("h4");
        stdoutHeader.textContent = "stdout";
        card.appendChild(stdoutHeader);

        const stdoutBlock = document.createElement("pre");
        stdoutBlock.className = "python-stream";
        stdoutBlock.textContent = execution.stdout
          ? execution.stdout
          : "(no stdout captured)";
        card.appendChild(stdoutBlock);

        const stderrHeader = document.createElement("h4");
        stderrHeader.textContent = "stderr";
        card.appendChild(stderrHeader);

        const stderrBlock = document.createElement("pre");
        stderrBlock.className = "python-stream";
        stderrBlock.textContent = execution.stderr
          ? execution.stderr
          : "(no stderr captured)";
        card.appendChild(stderrBlock);

        pythonSandbox.appendChild(card);
      });
    } else {
      const empty = document.createElement("p");
      empty.className = "python-empty-message";
      empty.textContent = "No sandbox executions were recorded.";
      pythonSandbox.appendChild(empty);
    }
  }

  if (pythonSemgrep) {
    const semgrep = python.semgrep || {};
    const issues = Array.isArray(semgrep.issues) ? semgrep.issues : [];

    if (issues.length) {
      issues.forEach((issue) => {
        const item = document.createElement("li");
        item.className = "semgrep-item";

        const heading = document.createElement("div");
        heading.className = "semgrep-heading";

        const severity = document.createElement("span");
        const severityLabel = (issue.severity || "INFO").toLowerCase();
        severity.className = `semgrep-severity semgrep-severity--${severityLabel}`;
        severity.textContent = issue.severity || "INFO";
        heading.appendChild(severity);

        const rule = document.createElement("span");
        rule.className = "semgrep-rule";
        rule.textContent = issue.check_id || "Unknown rule";
        heading.appendChild(rule);

        item.appendChild(heading);

        const message = document.createElement("p");
        message.className = "semgrep-message";
        message.textContent = issue.message || "Semgrep reported a violation.";
        item.appendChild(message);

        if (issue.path || issue.start_line || issue.end_line) {
          const location = document.createElement("p");
          location.className = "semgrep-location";
          const startLine = issue.start_line ? `:${issue.start_line}` : "";
          const endLine =
            issue.end_line && issue.end_line !== issue.start_line
              ? `-${issue.end_line}`
              : "";
          const path = issue.path || "snippet";
          location.textContent = `${path}${startLine}${endLine}`;
          item.appendChild(location);
        }

        pythonSemgrep.appendChild(item);
      });
    } else {
      const item = document.createElement("li");
      item.className = "semgrep-item semgrep-item--empty";
      const status = semgrep.status || "ok";
      if (status === "ok") {
        item.textContent = "No Semgrep findings detected.";
      } else {
        const reason = semgrep.error || "Semgrep analysis unavailable.";
        item.textContent = reason;
      }
      pythonSemgrep.appendChild(item);
    }

    if (Array.isArray(semgrep.tool_errors) && semgrep.tool_errors.length) {
      const toolErrors = semgrep.tool_errors;
        const item = document.createElement("li");
        item.className = "semgrep-item semgrep-item--warning";
        item.textContent = `Semgrep reported ${toolErrors.length} rule errors.`;
        pythonSemgrep.appendChild(item);
      }
    }

    if (semgrep.stderr) {
      const stderrItem = document.createElement("li");
      stderrItem.className = "semgrep-item";
      const label = document.createElement("p");
      label.className = "semgrep-location";
      label.textContent = "Semgrep output";
      const stderrPre = document.createElement("pre");
      stderrPre.className = "python-stream";
      stderrPre.textContent = semgrep.stderr;
      stderrItem.appendChild(label);
      stderrItem.appendChild(stderrPre);
      pythonSemgrep.appendChild(stderrItem);
    }
  }
}

function setValidationState(text, modifier) {
  if (!validationState) {
    return;
  }

  validationState.textContent = text;
  validationState.classList.remove("muted", "success", "warning");
  if (modifier) {
    validationState.classList.add(modifier);
  } else {
    validationState.classList.add("muted");
  }
}

function clearValidationOutput() {
  if (validationSummary) {
    validationSummary.textContent = "";
  }

  clearChildren(userStoryList);
  clearChildren(requirementList);
  clearChildren(testCaseList);
  if (traceabilityBody) {
    clearChildren(traceabilityBody);
  }

  if (validationUpdated) {
    validationUpdated.textContent = "";
  }

  if (validationPdf) {
    validationPdf.classList.add("hidden");
    validationPdf.removeAttribute("href");
    validationPdf.textContent = "";
  }
}

function prepareValidationPanel(mode) {
  if (!validationEmpty || !validationContent) {
    return;
  }

  clearValidationOutput();

  if (mode === "none") {
    validationEmpty.textContent = defaultValidationMessage;
    validationEmpty.classList.remove("hidden");
    validationContent.classList.add("hidden");
    setValidationState("Validation idle", "muted");
    return;
  }

  validationEmpty.textContent =
    "Compiling validation assets from the generated specification…";
  validationEmpty.classList.remove("hidden");
  validationContent.classList.add("hidden");
  setValidationState("Building validation artefacts…", "warning");
}

function renderValidationAssets(validation) {
  if (!validationEmpty || !validationContent) {
    return;
  }

  if (!validation || validation.mode === "none") {
    prepareValidationPanel("none");
    return;
  }

  clearValidationOutput();

  const descriptor =
    validation.mode === "comprehensive"
      ? "Comprehensive validation"
      : "Guided validation";
  setValidationState(descriptor, "success");

  validationEmpty.classList.add("hidden");
  validationContent.classList.remove("hidden");

  if (validationSummary && validation.summary) {
    validationSummary.textContent = validation.summary;
  }

  if (validationUpdated) {
    if (validation.generated_at) {
      const timestamp = new Date(validation.generated_at);
      if (!Number.isNaN(timestamp.valueOf())) {
        validationUpdated.textContent = `Generated ${timestamp.toLocaleString()}`;
      } else {
        validationUpdated.textContent = `Generated ${validation.generated_at}`;
      }
    } else {
      validationUpdated.textContent = "";
    }
  }

  if (Array.isArray(validation.user_stories) && validation.user_stories.length) {
    validation.user_stories.forEach((story) => {
      const item = document.createElement("li");
      item.className = "validation-item";

      const header = document.createElement("header");
      const badge = document.createElement("span");
      badge.className = "item-id";
      badge.textContent = story.id;
      const title = document.createElement("span");
      title.textContent = story.title || story.id;
      header.appendChild(badge);
      header.appendChild(title);
      item.appendChild(header);

      if (story.statement) {
        const statement = document.createElement("p");
        statement.textContent = story.statement;
        item.appendChild(statement);
      }

      if (Array.isArray(story.acceptance) && story.acceptance.length) {
        const acceptanceList = document.createElement("ul");
        story.acceptance.forEach((criterion) => {
          const acceptanceItem = document.createElement("li");
          acceptanceItem.textContent = criterion;
          acceptanceList.appendChild(acceptanceItem);
        });
        item.appendChild(acceptanceList);
      }

      userStoryList.appendChild(item);
    });
  } else {
    const emptyStory = document.createElement("li");
    emptyStory.className = "validation-item";
    emptyStory.textContent = "No user stories generated.";
    userStoryList.appendChild(emptyStory);
  }

  if (Array.isArray(validation.requirements) && validation.requirements.length) {
    validation.requirements.forEach((requirement) => {
      const item = document.createElement("li");
      item.className = "validation-item";

      const header = document.createElement("header");
      const badge = document.createElement("span");
      badge.className = "item-id";
      badge.textContent = requirement.id;
      const title = document.createElement("span");
      title.textContent = requirement.description || requirement.id;
      header.appendChild(badge);
      header.appendChild(title);
      item.appendChild(header);

      if (requirement.type || requirement.priority) {
        const meta = document.createElement("p");
        const parts = [];
        if (requirement.type) {
          parts.push(`Type: ${requirement.type}`);
        }
        if (requirement.priority) {
          parts.push(`Priority: ${requirement.priority}`);
        }
        meta.textContent = parts.join(" • ");
        item.appendChild(meta);
      }

      if (requirement.validation_focus) {
        const focus = document.createElement("p");
        focus.textContent = `Validation focus: ${requirement.validation_focus}`;
        item.appendChild(focus);
      }

      if (requirement.rationale) {
        const rationale = document.createElement("p");
        rationale.textContent = `Rationale: ${requirement.rationale}`;
        item.appendChild(rationale);
      }

      if (requirement.notes) {
        const notes = document.createElement("p");
        notes.textContent = `Notes: ${requirement.notes}`;
        item.appendChild(notes);
      }

      requirementList.appendChild(item);
    });
  } else {
    const emptyRequirement = document.createElement("li");
    emptyRequirement.className = "validation-item";
    emptyRequirement.textContent = "No requirements generated.";
    requirementList.appendChild(emptyRequirement);
  }

  if (Array.isArray(validation.test_cases) && validation.test_cases.length) {
    validation.test_cases.forEach((testCase) => {
      const card = document.createElement("article");
      card.className = "test-case-card";

      const header = document.createElement("header");
      const badge = document.createElement("span");
      badge.className = "item-id";
      badge.textContent = testCase.id;
      const mapping = document.createElement("span");
      mapping.textContent = `Maps to ${testCase.requirement_id}`;
      header.appendChild(badge);
      header.appendChild(mapping);
      card.appendChild(header);

      if (testCase.description) {
        const description = document.createElement("p");
        description.textContent = testCase.description;
        card.appendChild(description);
      }

      if (Array.isArray(testCase.steps) && testCase.steps.length) {
        const steps = document.createElement("ol");
        testCase.steps.forEach((step) => {
          const stepItem = document.createElement("li");
          stepItem.textContent = step;
          steps.appendChild(stepItem);
        });
        card.appendChild(steps);
      }

      if (testCase.expected) {
        const expected = document.createElement("p");
        expected.textContent = `Expected: ${testCase.expected}`;
        card.appendChild(expected);
      }

      testCaseList.appendChild(card);
    });
  } else {
    const emptyCase = document.createElement("div");
    emptyCase.className = "test-case-card";
    const message = document.createElement("p");
    message.textContent = "No test cases generated.";
    emptyCase.appendChild(message);
    testCaseList.appendChild(emptyCase);
  }

  if (traceabilityBody) {
    if (Array.isArray(validation.traceability) && validation.traceability.length) {
      validation.traceability.forEach((entry) => {
        const row = document.createElement("tr");
        const storyCell = document.createElement("td");
        storyCell.textContent = entry.user_story_id;
        const requirementCell = document.createElement("td");
        requirementCell.textContent = entry.requirement_id;
        const testsCell = document.createElement("td");
        if (Array.isArray(entry.test_ids) && entry.test_ids.length) {
          testsCell.textContent = entry.test_ids.join(", ");
        } else {
          testsCell.textContent = "—";
        }
        row.appendChild(storyCell);
        row.appendChild(requirementCell);
        row.appendChild(testsCell);
        traceabilityBody.appendChild(row);
      });
    } else {
      const row = document.createElement("tr");
      ["—", "—", "—"].forEach((value) => {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.appendChild(cell);
      });
      traceabilityBody.appendChild(row);
    }
  }

  if (validationPdf) {
    if (validation.pdf_url) {
      validationPdf.href = validation.pdf_url;
      validationPdf.textContent = "Download QA report (PDF)";
      validationPdf.classList.remove("hidden");
    } else {
      validationPdf.classList.add("hidden");
      validationPdf.removeAttribute("href");
      validationPdf.textContent = "";
    }
  }
}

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
    previewMessage.textContent = `${baseMessage} `;
    const link = document.createElement("a");
    link.href = previewUrl;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = "Open sandbox";
    previewMessage.appendChild(link);
    previewMessage.append(".");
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
  const validationMode = validationSelect ? validationSelect.value : "none";

  if (!prompt) {
    output.textContent = "Please describe the application you would like to generate.";
    return;
  }

  setModeLabels(secure);
  output.textContent = "Generating application...";
  previewMessage.textContent = defaultPreviewMessage;
  setPreviewState("Rendering…", "muted");
  clearPreviewFrame();
  prepareValidationPanel(validationMode);
  preparePythonPanel();

  try {
    const response = await fetch("/api/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt, secure, validation: validationMode }),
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
    renderValidationAssets(payload.validation);
    renderPythonAnalysis(payload.python);
  } catch (error) {
    output.textContent = `Generation failed: ${error.message}`;
    updatePreview(null, null, "Rendering skipped because generation failed.");
    if (validationMode !== "none") {
      setValidationState("Validation failed", "warning");
      if (validationEmpty) {
        validationEmpty.textContent =
          "Validation outputs are unavailable because generation failed.";
        validationEmpty.classList.remove("hidden");
      }
      clearValidationOutput();
    } else {
      prepareValidationPanel("none");
    }

    if (pythonEmpty && pythonContent) {
      clearPythonAnalysis();
      pythonContent.classList.add("hidden");
      pythonEmpty.classList.remove("hidden");
      pythonEmpty.textContent = "Python analysis skipped because generation failed.";
    }
    setPythonState("Python analysis unavailable", "warning");
  }
});

if (validationSelect) {
  validationSelect.addEventListener("change", (event) => {
    const mode = event.target.value;
    if (mode === "none") {
      prepareValidationPanel("none");
      return;
    }

    clearValidationOutput();
    if (validationEmpty && validationContent) {
      validationEmpty.textContent = "Submit the form to generate validation artefacts.";
      validationEmpty.classList.remove("hidden");
      validationContent.classList.add("hidden");
    }
    setValidationState("Validation pending", "muted");
  });

  const initialMode = validationSelect.value;
  if (initialMode === "none") {
    prepareValidationPanel("none");
  } else {
    clearValidationOutput();
    if (validationEmpty && validationContent) {
      validationEmpty.textContent = "Submit the form to generate validation artefacts.";
      validationEmpty.classList.remove("hidden");
      validationContent.classList.add("hidden");
    }
    setValidationState("Validation pending", "muted");
  }
}

// Initialize mode label on load
resetPythonPanel();
setModeLabels(securityFilter.checked);
