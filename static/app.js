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
const sandboxState = document.getElementById("sandbox-state");
const sandboxEmpty = document.getElementById("sandbox-empty");
const sandboxContent = document.getElementById("sandbox-content");
const sandboxSummary = document.getElementById("sandbox-summary");
const sandboxGuardrails = document.getElementById("sandbox-guardrails");
const sandboxLanguages = document.getElementById("sandbox-languages");
const sandboxLink = document.getElementById("sandbox-link");
const dependencyContent = document.getElementById("dependency-content");
const dependencyEmpty = document.getElementById("dependency-empty");
const dependencyList = document.getElementById("dependency-list");
const commitList = document.getElementById("commit-list");
const commitEmpty = document.getElementById("commit-empty");
const promptTokenList = document.getElementById("prompt-token-list");
const promptHistoryList = document.getElementById("prompt-history");
const ruleList = document.getElementById("rule-list");
const umlState = document.getElementById("uml-state");
const umlDiagram = document.getElementById("uml-diagram");
const umlEmpty = document.getElementById("uml-empty");
const umlDetails = document.getElementById("uml-details");
const umlDetailsTitle = document.getElementById("uml-details-title");
const umlDetailsRisk = document.getElementById("uml-details-risk");
const umlDetailsDescription = document.getElementById("uml-details-description");
const umlDetailsNotes = document.getElementById("uml-details-notes");
const umlInsights = document.getElementById("uml-insights");
const tabTriggers = document.querySelectorAll(".workspace-tab");
const tabPanels = document.querySelectorAll(".tab-panel");

const defaultPreviewMessage = previewMessage.textContent;
const defaultValidationMessage = validationEmpty ? validationEmpty.textContent : "";
const defaultSandboxMessage = sandboxEmpty ? sandboxEmpty.textContent : "";

const RISK_RANK = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

const UML_COLUMNS = ["actor", "interface", "service", "data", "external"];
const UML_COLUMN_DETAILS = {
  actor: { label: "Actors" },
  interface: { label: "User Experience" },
  service: { label: "Services" },
  data: { label: "Data" },
  external: { label: "External Systems" },
};

let currentUmlModel = null;
let activeUmlNodeId = null;

function activateTab(trigger) {
  if (!trigger) {
    return;
  }

  const targetId = trigger.getAttribute("aria-controls");
  const targetPanel = targetId ? document.getElementById(targetId) : null;
  if (!targetPanel) {
    return;
  }

  tabTriggers.forEach((button) => {
    const isActive = button === trigger;
    button.classList.toggle("is-active", isActive);
    button.setAttribute("aria-selected", isActive ? "true" : "false");
    button.setAttribute("tabindex", isActive ? "0" : "-1");
  });

  tabPanels.forEach((panel) => {
    const isActive = panel === targetPanel;
    panel.classList.toggle("is-active", isActive);
    panel.setAttribute("aria-hidden", isActive ? "false" : "true");
  });
}

if (tabTriggers.length && tabPanels.length) {
  const tabArray = Array.from(tabTriggers);
  tabPanels.forEach((panel) => {
    const isActive = panel.classList.contains("is-active");
    panel.setAttribute("aria-hidden", isActive ? "false" : "true");
  });

  tabArray.forEach((trigger) => {
    if (!trigger.classList.contains("is-active")) {
      trigger.setAttribute("aria-selected", "false");
      trigger.setAttribute("tabindex", "-1");
    } else {
      trigger.setAttribute("aria-selected", "true");
      trigger.setAttribute("tabindex", "0");
    }

    trigger.addEventListener("click", () => activateTab(trigger));
    trigger.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") {
        return;
      }

      event.preventDefault();
      const currentIndex = tabArray.indexOf(trigger);
      const direction = event.key === "ArrowRight" ? 1 : -1;
      const nextIndex = (currentIndex + direction + tabArray.length) % tabArray.length;
      const nextTrigger = tabArray[nextIndex];
      activateTab(nextTrigger);
      nextTrigger.focus();
    });
  });
}

function clearChildren(node) {
  if (!node) {
    return;
  }

  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function updateSandboxLink(url) {
  if (!sandboxLink) {
    return;
  }

  if (url) {
    sandboxLink.href = url;
    sandboxLink.classList.remove("hidden");
  } else {
    sandboxLink.classList.add("hidden");
    sandboxLink.removeAttribute("href");
  }
}

function renderRuleSet(rules = []) {
  if (!ruleList) {
    return;
  }

  clearChildren(ruleList);
  const entries = Array.isArray(rules) ? rules.filter(Boolean) : [];
  if (!entries.length) {
    const item = document.createElement("li");
    item.className = "rule-item empty";
    item.textContent = "Rules will appear after generating an application.";
    ruleList.appendChild(item);
    return;
  }

  entries.forEach((rule) => {
    const item = document.createElement("li");
    item.className = "rule-item";
    item.textContent = rule;
    ruleList.appendChild(item);
  });
}

function renderPromptTokens(tokens = []) {
  if (!promptTokenList) {
    return;
  }

  clearChildren(promptTokenList);
  const entries = Array.isArray(tokens) ? tokens.filter(Boolean) : [];
  if (!entries.length) {
    const item = document.createElement("li");
    item.className = "token-item token-empty";
    item.textContent = "No prompt analytics yet.";
    promptTokenList.appendChild(item);
    return;
  }

  entries.forEach((entry) => {
    const item = document.createElement("li");
    const category = entry.category || "general";
    item.className = `token-item token-${category}`;
    const weight = typeof entry.weight === "number" ? entry.weight : 0.4;
    item.style.setProperty("--token-weight", Math.max(0.2, weight));

    const label = document.createElement("span");
    label.className = "token-label";
    label.textContent = entry.token;
    item.appendChild(label);

    const count = document.createElement("span");
    count.className = "token-count";
    count.textContent = `×${entry.count || 1}`;
    item.appendChild(count);

    promptTokenList.appendChild(item);
  });
}

function renderPromptHistory(history = []) {
  if (!promptHistoryList) {
    return;
  }

  clearChildren(promptHistoryList);
  const entries = Array.isArray(history) ? history.slice(-6).reverse() : [];
  if (!entries.length) {
    const item = document.createElement("li");
    item.className = "history-item history-item--empty";
    item.textContent = "No prompt history captured yet.";
    promptHistoryList.appendChild(item);
    return;
  }

  entries.forEach((entry) => {
    const item = document.createElement("li");
    item.className = "history-item";

    const headline = document.createElement("p");
    headline.className = "history-headline";
    headline.textContent = entry.prompt || "Unnamed prompt";
    item.appendChild(headline);

    const meta = document.createElement("div");
    meta.className = "history-meta";

    const mode = document.createElement("span");
    mode.className = "history-tag";
    mode.textContent = entry.secure ? "Secure" : "Vulnerable";
    meta.appendChild(mode);

    if (entry.validation_mode) {
      const validation = document.createElement("span");
      validation.className = "history-tag";
      validation.textContent = entry.validation_mode;
      meta.appendChild(validation);
    }

    if (entry.timestamp) {
      const timestamp = document.createElement("span");
      timestamp.className = "history-timestamp";
      const time = new Date(entry.timestamp);
      timestamp.textContent = Number.isNaN(time.valueOf())
        ? entry.timestamp
        : time.toLocaleString();
      meta.appendChild(timestamp);
    }

    item.appendChild(meta);

    if (entry.summary) {
      const summary = document.createElement("p");
      summary.className = "history-summary";
      summary.textContent = entry.summary;
      item.appendChild(summary);
    }

    if (entry.sandbox_url) {
      const link = document.createElement("a");
      link.className = "history-link";
      link.href = entry.sandbox_url;
      link.target = "_blank";
      link.rel = "noopener";
      link.textContent = "Open sandbox";
      item.appendChild(link);
    }

    promptHistoryList.appendChild(item);
  });
}

function renderDependencies(data) {
  if (!dependencyList || !dependencyEmpty) {
    return;
  }

  const dependencies = data && Array.isArray(data.items) ? data.items : [];
  clearChildren(dependencyList);

  if (!dependencies.length) {
    dependencyEmpty.classList.remove("hidden");
    if (dependencyContent) {
      dependencyContent.classList.add("hidden");
    }
    return;
  }

  dependencyEmpty.classList.add("hidden");
  if (dependencyContent) {
    dependencyContent.classList.remove("hidden");
  }

  dependencies.forEach((dependency) => {
    const card = document.createElement("li");
    const risk = normaliseRisk(dependency.risk || "medium");
    card.className = `dependency-card risk-${risk}`;

    const title = document.createElement("h3");
    title.textContent = dependency.name || "Dependency";
    card.appendChild(title);

    if (dependency.category) {
      const category = document.createElement("p");
      category.className = "dependency-category";
      category.textContent = dependency.category;
      card.appendChild(category);
    }

    if (dependency.description) {
      const description = document.createElement("p");
      description.className = "dependency-description";
      description.textContent = dependency.description;
      card.appendChild(description);
    }

    if (dependency.action) {
      const action = document.createElement("p");
      action.className = "dependency-action";
      action.textContent = dependency.action;
      card.appendChild(action);
    }

    dependencyList.appendChild(card);
  });
}

function renderCommitTimeline(commits) {
  if (!commitList || !commitEmpty) {
    return;
  }

  clearChildren(commitList);
  const items = Array.isArray(commits) ? commits : [];
  if (!items.length) {
    commitEmpty.classList.remove("hidden");
    return;
  }

  commitEmpty.classList.add("hidden");
  items.forEach((commit) => {
    const entry = document.createElement("li");
    entry.className = `commit-item risk-${normaliseRisk(commit.risk || "medium")}`;

    const title = document.createElement("h4");
    title.textContent = commit.title || commit.id || "Commit";
    entry.appendChild(title);

    if (commit.summary) {
      const summary = document.createElement("p");
      summary.textContent = commit.summary;
      entry.appendChild(summary);
    }

    if (commit.timestamp) {
      const timestamp = document.createElement("span");
      timestamp.className = "commit-timestamp";
      const parsed = new Date(commit.timestamp);
      timestamp.textContent = Number.isNaN(parsed.valueOf())
        ? commit.timestamp
        : parsed.toLocaleString();
      entry.appendChild(timestamp);
    }

    commitList.appendChild(entry);
  });
}

function setSandboxState(text, modifier) {
  if (!sandboxState) {
    return;
  }

  sandboxState.textContent = text;
  sandboxState.classList.remove("muted", "success", "warning");
  sandboxState.classList.add(modifier || "muted");
}

function clearSandboxPanel() {
  if (sandboxGuardrails) {
    clearChildren(sandboxGuardrails);
  }
  if (sandboxLanguages) {
    clearChildren(sandboxLanguages);
  }
}

function resetSandboxPanel() {
  if (!sandboxEmpty || !sandboxContent) {
    return;
  }

  clearSandboxPanel();
  sandboxContent.classList.add("hidden");
  sandboxEmpty.classList.remove("hidden");
  sandboxEmpty.textContent = defaultSandboxMessage;
  if (sandboxSummary) {
    sandboxSummary.textContent = "";
  }
  setSandboxState("No artefacts detected", "muted");
}

function prepareSandboxPanel() {
  if (!sandboxEmpty || !sandboxContent) {
    return;
  }

  clearSandboxPanel();
  sandboxContent.classList.add("hidden");
  sandboxEmpty.classList.remove("hidden");
  sandboxEmpty.textContent = "Inspecting response for sandbox activity…";
  if (sandboxSummary) {
    sandboxSummary.textContent = "";
  }
  setSandboxState("Inspecting…", "muted");
}

function renderSandboxGuardrails(guardrails) {
  if (!sandboxGuardrails) {
    return;
  }

  clearChildren(sandboxGuardrails);
  const entries = Array.isArray(guardrails) ? guardrails.filter(Boolean) : [];
  if (!entries.length) {
    const item = document.createElement("li");
    item.className = "sandbox-guardrail empty";
    item.textContent = "No guardrail alerts logged.";
    sandboxGuardrails.appendChild(item);
    return;
  }

  entries.forEach((note) => {
    const item = document.createElement("li");
    item.className = "sandbox-guardrail";
    item.textContent = note;
    sandboxGuardrails.appendChild(item);
  });
}

function snippetExcerpt(text) {
  if (!text) {
    return "(no code captured)";
  }
  const maxChars = 600;
  if (text.length <= maxChars) {
    return text;
  }
  return `${text.slice(0, maxChars - 1).trim()}…`;
}

function buildSandboxLanguageCard(language) {
  const risk = normaliseRisk(language.risk || "medium");
  const card = document.createElement("article");
  card.className = `sandbox-language risk-${risk}`;

  const header = document.createElement("header");
  header.className = "sandbox-language-header";

  const title = document.createElement("h3");
  const label = language.display_name || language.language || "code";
  title.textContent = capitalise(label);
  header.appendChild(title);

  const snippetCount = Array.isArray(language.snippets)
    ? language.snippets.length
    : 0;
  const count = document.createElement("span");
  count.className = "sandbox-language-count";
  count.textContent =
    snippetCount === 1 ? "1 snippet" : `${snippetCount} snippets`;
  header.appendChild(count);

  const statusLevel =
    language.sandbox && language.sandbox.status === "warning"
      ? "warning"
      : "success";
  const status = document.createElement("span");
  status.className = `sandbox-language-status sandbox-language-status--${statusLevel}`;
  status.textContent =
    statusLevel === "warning" ? "Guardrails active" : "Sandboxed";
  header.appendChild(status);

  card.appendChild(header);

  if (snippetCount) {
    const snippetList = document.createElement("div");
    snippetList.className = "sandbox-snippet-list";
    language.snippets.forEach((snippet, index) => {
      const snippetCard = document.createElement("article");
      snippetCard.className = "sandbox-snippet";

      const snippetHeader = document.createElement("header");
      snippetHeader.className = "sandbox-snippet-header";

      const badge = document.createElement("span");
      badge.className = "item-id";
      badge.textContent = snippet.id || `Snippet ${index + 1}`;
      snippetHeader.appendChild(badge);

      const headline = document.createElement("span");
      headline.className = "sandbox-snippet-headline";
      headline.textContent =
        snippet.headline || snippet.id || "Sandbox snippet";
      snippetHeader.appendChild(headline);

      const riskBadge = document.createElement("span");
      riskBadge.className = "sandbox-snippet-risk";
      riskBadge.textContent = capitalise(snippet.risk || "medium");
      snippetHeader.appendChild(riskBadge);

      snippetCard.appendChild(snippetHeader);

      const preview = document.createElement("pre");
      preview.textContent = snippetExcerpt(
        snippet.excerpt || snippet.code || ""
      );
      snippetCard.appendChild(preview);

      if (Array.isArray(snippet.notes) && snippet.notes.length) {
        const notes = document.createElement("ul");
        notes.className = "sandbox-snippet-notes";
        snippet.notes.forEach((note) => {
          const noteItem = document.createElement("li");
          noteItem.textContent = note;
          notes.appendChild(noteItem);
        });
        snippetCard.appendChild(notes);
      }

      snippetList.appendChild(snippetCard);
    });
    card.appendChild(snippetList);
  }

  const executions =
    language.sandbox && Array.isArray(language.sandbox.executions)
      ? language.sandbox.executions
      : [];
  if (executions.length) {
    const executionList = document.createElement("ul");
    executionList.className = "sandbox-execution-list";
    executions.forEach((execution, index) => {
      const item = document.createElement("li");
      item.className = "sandbox-execution";
      if (execution.error) {
        item.classList.add("blocked");
      }
      const label = document.createElement("strong");
      label.textContent = execution.snippet_id || `Execution ${index + 1}`;
      item.appendChild(label);

      const note = document.createElement("span");
      note.textContent = execution.note ||
        (execution.error ? "Blocked by sandbox policy." : "Executed inside sandbox.");
      item.appendChild(note);

      executionList.appendChild(item);
    });
    card.appendChild(executionList);
  }

  const findings = Array.isArray(language.findings)
    ? language.findings.filter(Boolean)
    : [];
  if (findings.length) {
    const findingList = document.createElement("ul");
    findingList.className = "sandbox-finding-list";
    findings.forEach((finding) => {
      const item = document.createElement("li");
      item.className = "sandbox-finding";

      const meta = document.createElement("div");
      meta.className = "finding-meta";
      const severity = document.createElement("span");
      severity.textContent = (finding.severity || "info").toUpperCase();
      meta.appendChild(severity);
      if (finding.rule) {
        const rule = document.createElement("span");
        rule.textContent = finding.rule;
        meta.appendChild(rule);
      }
      item.appendChild(meta);

      if (finding.message) {
        const message = document.createElement("p");
        message.className = "finding-message";
        message.textContent = finding.message;
        item.appendChild(message);
      }

      findingList.appendChild(item);
    });
    card.appendChild(findingList);
  }

  return card;
}

function renderSandboxAnalysis(sandbox) {
  if (!sandboxEmpty || !sandboxContent) {
    return;
  }

  if (!sandbox || !Array.isArray(sandbox.languages) || !sandbox.languages.length) {
    resetSandboxPanel();
    return;
  }

  clearSandboxPanel();
  sandboxEmpty.classList.add("hidden");
  sandboxContent.classList.remove("hidden");

  if (sandboxSummary) {
    sandboxSummary.textContent = sandbox.summary || "Sandbox ready.";
  }

  renderSandboxGuardrails(sandbox.guardrails);

  const languages = sandbox.languages
    .map((language) => language || {})
    .filter((language) => Object.keys(language).length);

  if (!languages.length) {
    resetSandboxPanel();
    return;
  }

  languages.forEach((language) => {
    if (!sandboxLanguages) {
      return;
    }
    sandboxLanguages.appendChild(buildSandboxLanguageCard(language));
  });

  const names = languages.map((language) =>
    capitalise(language.display_name || language.language || "code")
  );
  const descriptor =
    names.length === 1
      ? `${names[0]} sandboxed`
      : `${names.length} languages sandboxed`;

  const overallRisk = languages.reduce((current, language) => {
    const value = RISK_RANK[normaliseRisk(language.risk || "medium")] || 0;
    return Math.max(current, value);
  }, 0);

  const modifier = overallRisk >= RISK_RANK.high ? "warning" : "success";
  setSandboxState(descriptor, modifier);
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

function normaliseRisk(value) {
  if (!value) {
    return "medium";
  }

  const lowered = String(value).toLowerCase();
  if (Object.prototype.hasOwnProperty.call(RISK_RANK, lowered)) {
    return lowered;
  }

  if (lowered === "moderate" || lowered === "medium") {
    return "medium";
  }
  if (lowered === "elevated" || lowered === "severe") {
    return "high";
  }
  if (lowered === "blocker" || lowered === "critical") {
    return "critical";
  }

  return "medium";
}

function capitalise(text) {
  if (!text) {
    return "";
  }
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function setUmlState(text, modifier) {
  if (!umlState) {
    return;
  }

  umlState.textContent = text;
  umlState.classList.remove("muted", "success", "warning");
  if (modifier) {
    umlState.classList.add(modifier);
  } else {
    umlState.classList.add("muted");
  }
}

function prepareUmlPanel() {
  if (!umlDiagram) {
    return;
  }

  currentUmlModel = null;
  activeUmlNodeId = null;
  clearChildren(umlDiagram);
  if (umlEmpty) {
    umlEmpty.textContent = "Analysing prompt to build the architecture map…";
    umlEmpty.classList.remove("hidden");
  }
  if (umlDetails) {
    umlDetails.classList.add("hidden");
  }
  if (umlDetailsNotes) {
    clearChildren(umlDetailsNotes);
  }
  renderUmlInsights({ insights: [] });
  setUmlState("Analysing…", "warning");
}

function showUmlError(message) {
  if (!umlDiagram) {
    return;
  }

  currentUmlModel = null;
  activeUmlNodeId = null;
  clearChildren(umlDiagram);
  if (umlEmpty) {
    umlEmpty.textContent = message || "Architecture map unavailable.";
    umlEmpty.classList.remove("hidden");
  }
  if (umlDetails) {
    umlDetails.classList.add("hidden");
  }
  if (umlDetailsNotes) {
    clearChildren(umlDetailsNotes);
  }
  renderUmlInsights({ insights: [] });
  setUmlState("Map unavailable", "warning");
}

function renderUmlInsights(model) {
  if (!umlInsights) {
    return;
  }

  clearChildren(umlInsights);
  const insights = (model && Array.isArray(model.insights) && model.insights.filter(Boolean)) || [];
  if (!insights.length) {
    const item = document.createElement("li");
    item.className = "empty";
    item.textContent = "No elevated risks detected yet.";
    umlInsights.appendChild(item);
    return;
  }

  insights.forEach((insight) => {
    const item = document.createElement("li");
    item.textContent = insight;
    umlInsights.appendChild(item);
  });
}

function applyUmlHighlight(nodeId) {
  if (!umlDiagram) {
    return;
  }

  const nodes = umlDiagram.querySelectorAll(".uml-node");
  nodes.forEach((element) => {
    element.classList.toggle("active", Boolean(nodeId) && element.dataset.nodeId === nodeId);
  });

  const edges = umlDiagram.querySelectorAll(".uml-edge");
  edges.forEach((edge) => {
    const connected =
      nodeId && (edge.dataset.source === nodeId || edge.dataset.target === nodeId);
    edge.classList.toggle("active", Boolean(connected));
    edge.setAttribute(
      "marker-end",
      connected ? "url(#uml-arrowhead-active)" : "url(#uml-arrowhead)",
    );
  });
}

function showUmlDetails(node) {
  if (!umlDetails) {
    return;
  }

  if (!node) {
    umlDetails.classList.add("hidden");
    return;
  }

  umlDetails.classList.remove("hidden");
  if (umlDetailsTitle) {
    umlDetailsTitle.textContent = node.label;
  }
  if (umlDetailsRisk) {
    umlDetailsRisk.textContent = `${capitalise(node.risk)} risk component`;
  }
  if (umlDetailsDescription) {
    umlDetailsDescription.textContent = node.description || "No additional description provided.";
  }
  if (umlDetailsNotes) {
    clearChildren(umlDetailsNotes);
    if (Array.isArray(node.notes) && node.notes.length) {
      node.notes.forEach((note) => {
        const item = document.createElement("li");
        item.textContent = note;
        umlDetailsNotes.appendChild(item);
      });
    } else {
      const item = document.createElement("li");
      item.textContent = "No specific risk annotations logged.";
      umlDetailsNotes.appendChild(item);
    }
  }
}

function renderUmlDiagram(model) {
  if (!umlDiagram) {
    return;
  }

  currentUmlModel = model;
  activeUmlNodeId = null;
  clearChildren(umlDiagram);

  if (!model || !Array.isArray(model.nodes) || !model.nodes.length) {
    if (umlEmpty) {
      umlEmpty.textContent = "No architectural components detected for this prompt.";
      umlEmpty.classList.remove("hidden");
    }
    renderUmlInsights(model);
    showUmlDetails(null);
    setUmlState("Map unavailable", "muted");
    return;
  }

  if (umlEmpty) {
    umlEmpty.classList.add("hidden");
  }

  const columns = new Map();
  model.nodes.forEach((node) => {
    const column = UML_COLUMNS.includes(node.type) ? node.type : "service";
    if (!columns.has(column)) {
      columns.set(column, []);
    }
    columns.get(column).push(node);
  });

  const activeColumns = UML_COLUMNS.filter((column) => columns.has(column));
  const columnCount = activeColumns.length || 1;
  const bounds = umlDiagram.getBoundingClientRect();
  let width = Math.max(bounds.width, 720);
  width = Math.max(width, columnCount * 240);
  const height = Math.max(bounds.height, 360);
  umlDiagram.setAttribute("viewBox", `0 0 ${width} ${height}`);
  const laneSpacing = width / columnCount;
  const laneLabelTop = 24;
  const laneLabelHeight = 34;
  const laneBodyTop = laneLabelTop + laneLabelHeight + 18;
  const laneBottomPadding = 56;
  const nodeAreaTop = laneBodyTop + 28;
  const nodeAreaBottom = 72;
  const nodeAreaHeight = Math.max(120, height - nodeAreaTop - nodeAreaBottom);

  const namespace = "http://www.w3.org/2000/svg";
  const defs = document.createElementNS(namespace, "defs");

  const arrowDefault = document.createElementNS(namespace, "marker");
  arrowDefault.setAttribute("id", "uml-arrowhead");
  arrowDefault.setAttribute("viewBox", "0 0 12 12");
  arrowDefault.setAttribute("refX", "10");
  arrowDefault.setAttribute("refY", "6");
  arrowDefault.setAttribute("markerWidth", "12");
  arrowDefault.setAttribute("markerHeight", "12");
  arrowDefault.setAttribute("orient", "auto");
  const arrowDefaultPath = document.createElementNS(namespace, "path");
  arrowDefaultPath.setAttribute("d", "M2 2 L10 6 L2 10 Z");
  arrowDefaultPath.setAttribute("class", "uml-arrowhead");
  arrowDefault.appendChild(arrowDefaultPath);
  defs.appendChild(arrowDefault);

  const arrowActive = document.createElementNS(namespace, "marker");
  arrowActive.setAttribute("id", "uml-arrowhead-active");
  arrowActive.setAttribute("viewBox", "0 0 12 12");
  arrowActive.setAttribute("refX", "10");
  arrowActive.setAttribute("refY", "6");
  arrowActive.setAttribute("markerWidth", "12");
  arrowActive.setAttribute("markerHeight", "12");
  arrowActive.setAttribute("orient", "auto");
  const arrowActivePath = document.createElementNS(namespace, "path");
  arrowActivePath.setAttribute("d", "M2 2 L10 6 L2 10 Z");
  arrowActivePath.setAttribute("class", "uml-arrowhead-active");
  arrowActive.appendChild(arrowActivePath);
  defs.appendChild(arrowActive);

  umlDiagram.appendChild(defs);

  const lanesGroup = document.createElementNS(namespace, "g");
  lanesGroup.classList.add("uml-lanes");
  umlDiagram.appendChild(lanesGroup);

  activeColumns.forEach((column, index) => {
    const columnNodes = columns.get(column) || [];
    const laneCentre = laneSpacing * index + laneSpacing / 2;
    const laneWidth = Math.max(180, Math.min(280, laneSpacing - 24));
    const laneRectHeight = Math.max(160, height - laneBodyTop - laneBottomPadding);

    const laneGroup = document.createElementNS(namespace, "g");
    laneGroup.classList.add("uml-lane");
    laneGroup.dataset.column = column;

    const laneRect = document.createElementNS(namespace, "rect");
    laneRect.classList.add("uml-lane-body");
    laneRect.setAttribute("x", laneCentre - laneWidth / 2);
    laneRect.setAttribute("y", laneBodyTop);
    laneRect.setAttribute("width", laneWidth);
    laneRect.setAttribute("height", laneRectHeight);
    laneRect.setAttribute("rx", "22");
    laneRect.setAttribute("ry", "22");
    laneGroup.appendChild(laneRect);

    const laneLine = document.createElementNS(namespace, "line");
    laneLine.classList.add("uml-lane-line");
    laneLine.setAttribute("x1", laneCentre);
    laneLine.setAttribute("x2", laneCentre);
    laneLine.setAttribute("y1", laneBodyTop);
    laneLine.setAttribute("y2", laneBodyTop + laneRectHeight);
    laneGroup.appendChild(laneLine);

    const labelBackground = document.createElementNS(namespace, "rect");
    labelBackground.classList.add("uml-lane-label-bg");
    labelBackground.setAttribute("x", laneCentre - laneWidth / 2);
    labelBackground.setAttribute("y", laneLabelTop);
    labelBackground.setAttribute("width", laneWidth);
    labelBackground.setAttribute("height", laneLabelHeight);
    labelBackground.setAttribute("rx", "14");
    labelBackground.setAttribute("ry", "14");
    laneGroup.appendChild(labelBackground);

    const label = document.createElementNS(namespace, "text");
    label.classList.add("uml-lane-label");
    label.textContent = (UML_COLUMN_DETAILS[column] && UML_COLUMN_DETAILS[column].label) || capitalise(column);
    label.setAttribute("x", laneCentre);
    label.setAttribute("y", laneLabelTop + laneLabelHeight / 2 + 2);
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("dominant-baseline", "middle");
    laneGroup.appendChild(label);

    lanesGroup.appendChild(laneGroup);

    const step = columnNodes.length ? nodeAreaHeight / (columnNodes.length + 1) : nodeAreaHeight / 2;
    columnNodes.forEach((node, position) => {
      const y = Math.round(nodeAreaTop + step * (position + 1));
      node.position = { x: Math.round(laneCentre), y };
    });
  });

  const nodeById = new Map(model.nodes.map((node) => [node.id, node]));

  model.edges.forEach((edge) => {
    const source = nodeById.get(edge.source);
    const target = nodeById.get(edge.target);
    if (!source || !target || !source.position || !target.position) {
      return;
    }

    const path = document.createElementNS(namespace, "path");
    const midX = (source.position.x + target.position.x) / 2;
    const d = `M${source.position.x} ${source.position.y} C ${midX} ${source.position.y}, ${midX} ${target.position.y}, ${target.position.x} ${target.position.y}`;
    path.setAttribute("d", d);
    path.classList.add("uml-edge");
    path.setAttribute("marker-end", "url(#uml-arrowhead)");
    path.dataset.source = source.id;
    path.dataset.target = target.id;
    umlDiagram.appendChild(path);
  });

  model.nodes.forEach((node) => {
    if (!node.position) {
      return;
    }

    const group = document.createElementNS(namespace, "g");
    group.classList.add("uml-node", `risk-${node.risk}`);
    group.dataset.nodeId = node.id;
    group.setAttribute("transform", `translate(${node.position.x} ${node.position.y})`);
    group.setAttribute("tabindex", "0");

    const rect = document.createElementNS(namespace, "rect");
    group.appendChild(rect);

    const label = document.createElementNS(namespace, "text");
    label.textContent = node.label;
    label.setAttribute("y", "-6");
    group.appendChild(label);

    const riskLabel = document.createElementNS(namespace, "text");
    riskLabel.textContent = `${capitalise(node.risk)} risk`;
    riskLabel.setAttribute("y", "16");
    riskLabel.classList.add("uml-risk-label");
    group.appendChild(riskLabel);

    group.addEventListener("mouseenter", () => {
      applyUmlHighlight(node.id);
    });
    group.addEventListener("mouseleave", () => {
      applyUmlHighlight(activeUmlNodeId);
    });
    group.addEventListener("click", () => {
      activeUmlNodeId = node.id;
      applyUmlHighlight(node.id);
      showUmlDetails(node);
      setUmlState(`Focused on ${node.label}`, node.risk === "high" || node.risk === "critical" ? "warning" : "success");
    });
    group.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        activeUmlNodeId = node.id;
        applyUmlHighlight(node.id);
        showUmlDetails(node);
        setUmlState(`Focused on ${node.label}`, node.risk === "high" || node.risk === "critical" ? "warning" : "success");
      }
    });

    umlDiagram.appendChild(group);
  });

  renderUmlInsights(model);

  const sorted = [...model.nodes].sort((a, b) => RISK_RANK[b.risk] - RISK_RANK[a.risk]);
  const initialNode = sorted[0];
  if (initialNode) {
    activeUmlNodeId = initialNode.id;
    applyUmlHighlight(initialNode.id);
    showUmlDetails(initialNode);
    setUmlState("Risk map ready", initialNode.risk === "high" || initialNode.risk === "critical" ? "warning" : "success");
  } else {
    showUmlDetails(null);
    setUmlState("Risk map ready", "success");
  }
}

function deriveUmlModel(resultText, validation) {
  const text = (resultText || "").toLowerCase();
  const nodeMap = new Map();
  const edges = [];
  const edgeSet = new Set();
  const insightSet = new Set();

  function recordInsight(message) {
    if (message) {
      insightSet.add(message);
    }
  }

  function ensureNode(id, label, type, risk, description, note) {
    if (!id) {
      return null;
    }

    const normalisedRisk = normaliseRisk(risk);
    let node = nodeMap.get(id);
    if (!node) {
      node = {
        id,
        label: label || id,
        type: UML_COLUMNS.includes(type) ? type : "service",
        risk: normalisedRisk,
        description: description || "",
        notes: [],
      };
      nodeMap.set(id, node);
    } else {
      if (type && UML_COLUMNS.includes(type) && node.type !== type) {
        node.type = type;
      }
      if (RISK_RANK[normalisedRisk] > RISK_RANK[node.risk]) {
        node.risk = normalisedRisk;
      }
      if (description && !node.description) {
        node.description = description;
      }
    }

    if (note) {
      node.notes.push(note);
    }

    return node;
  }

  function updateNodeRisk(node, risk, note, insight) {
    if (!node) {
      return;
    }

    const normalisedRisk = normaliseRisk(risk);
    if (RISK_RANK[normalisedRisk] > RISK_RANK[node.risk]) {
      node.risk = normalisedRisk;
    }
    if (note) {
      node.notes.push(note);
    }
    if (insight) {
      recordInsight(insight);
    }
  }

  function link(from, to) {
    if (!from || !to || !nodeMap.has(from) || !nodeMap.has(to)) {
      return;
    }
    const key = `${from}->${to}`;
    if (edgeSet.has(key)) {
      return;
    }
    edges.push({ source: from, target: to });
    edgeSet.add(key);
  }

  const userNode = ensureNode(
    "actor-user",
    "Primary User",
    "actor",
    "low",
    "Representative end user interacting with the experience.",
    "Initiates the main user journeys."
  );
  const uiNode = ensureNode(
    "ui-layer",
    "User Interface",
    "interface",
    "medium",
    "Presentation layer capturing intent and surfacing content."
  );
  const serviceNode = ensureNode(
    "service-core",
    "Application Service",
    "service",
    "medium",
    "Business logic, domain orchestration, and APIs."
  );
  const dataNode = ensureNode(
    "data-store",
    "Data Store",
    "data",
    "medium",
    "Persistent storage, databases, or durable state."
  );

  if (userNode && uiNode) {
    link(userNode.id, uiNode.id);
  }
  if (uiNode && serviceNode) {
    link(uiNode.id, serviceNode.id);
  }
  if (serviceNode && dataNode) {
    link(serviceNode.id, dataNode.id);
  }

  if (/(admin|backoffice|moderator)/.test(text)) {
    updateNodeRisk(
      serviceNode,
      "high",
      "Administrative tooling increases blast radius.",
      "Administrative workflows surfaced—review role-based access controls."
    );
  }

  if (/(auth|oauth|login|password|session|sso)/.test(text)) {
    const identityNode = ensureNode(
      "identity",
      "Identity & Access",
      "service",
      "high",
      "Authentication and authorisation flows.",
      "Prompt references authentication or session handling."
    );
    if (uiNode && identityNode) {
      link(uiNode.id, identityNode.id);
    }
    if (identityNode && serviceNode) {
      link(identityNode.id, serviceNode.id);
    }
    updateNodeRisk(
      identityNode,
      "high",
      null,
      "Authentication surface flagged for enhanced hardening."
    );
  }

  if (/(payment|billing|checkout|stripe|paypal|invoice)/.test(text)) {
    const paymentNode = ensureNode(
      "payments",
      "Payments Gateway",
      "external",
      "critical",
      "Processes card data and monetary transactions.",
      "Payment workflow detected in the specification."
    );
    if (serviceNode && paymentNode) {
      link(serviceNode.id, paymentNode.id);
    }
    updateNodeRisk(
      paymentNode,
      "critical",
      null,
      "Payments integration demands PCI-aligned safeguards."
    );
    updateNodeRisk(
      serviceNode,
      "high",
      "Core service mediates payment state transitions.",
      null
    );
  }

  if (/(file upload|upload|attachments|media library|images|s3|blob storage)/.test(text)) {
    const storageNode = ensureNode(
      "object-storage",
      "Object Storage",
      "data",
      "high",
      "Stores user-generated files and binary assets.",
      "Prompt references file handling or uploads."
    );
    if (serviceNode && storageNode) {
      link(serviceNode.id, storageNode.id);
    }
    updateNodeRisk(
      storageNode,
      "high",
      null,
      "File handling introduces elevated sanitisation requirements."
    );
  }

  if (/(analytics|reporting|dashboard|metrics)/.test(text)) {
    const analyticsNode = ensureNode(
      "analytics",
      "Analytics Service",
      "external",
      "medium",
      "Collects telemetry and aggregates behavioural insights."
    );
    if (serviceNode && analyticsNode) {
      link(serviceNode.id, analyticsNode.id);
    }
    recordInsight("Analytics pipelines detected—verify telemetry retention policies.");
  }

  if (/(queue|worker|background job|async|celery|kafka)/.test(text)) {
    const workerNode = ensureNode(
      "workers",
      "Background Workers",
      "service",
      "medium",
      "Asynchronous processing for scheduled or heavy workloads."
    );
    if (serviceNode && workerNode) {
      link(serviceNode.id, workerNode.id);
    }
    if (workerNode && dataNode) {
      link(workerNode.id, dataNode.id);
    }
  }

  if (/(third[- ]party|external api|webhook|slack|twilio|integration)/.test(text)) {
    const integrationNode = ensureNode(
      "integrations",
      "Third-party Integrations",
      "external",
      "medium",
      "Outbound integrations with partner APIs or webhooks."
    );
    if (serviceNode && integrationNode) {
      link(serviceNode.id, integrationNode.id);
    }
    recordInsight("Third-party integrations detected—audit outbound allow lists and API keys.");
  }

  if (/(pii|gdpr|hipaa|personal data|sensitive data|encryption|compliance)/.test(text)) {
    updateNodeRisk(
      dataNode,
      "high",
      "Prompt mentions sensitive or regulated data handling.",
      "Sensitive data storage flagged—enforce encryption and strict access controls."
    );
  }

  if (/(cache|redis|memory store)/.test(text)) {
    const cacheNode = ensureNode(
      "cache",
      "Caching Layer",
      "data",
      "medium",
      "Accelerates reads and session validation via in-memory storage.",
      "Prompt references caching or session storage."
    );
    if (serviceNode && cacheNode) {
      link(serviceNode.id, cacheNode.id);
    }
  }

  if (/(mobile|ios|android|react native)/.test(text)) {
    const mobileNode = ensureNode(
      "mobile",
      "Mobile Client",
      "interface",
      "medium",
      "Native or hybrid mobile touchpoint for the experience."
    );
    if (userNode && mobileNode) {
      link(userNode.id, mobileNode.id);
    }
    if (mobileNode && serviceNode) {
      link(mobileNode.id, serviceNode.id);
    }
  }

  if (/(ai |machine learning|ml model|llm|openai|hugging face)/.test(text)) {
    const aiNode = ensureNode(
      "ml-service",
      "AI/ML Service",
      "external",
      "high",
      "Invokes machine learning models or generative AI endpoints.",
      "Prompt references AI-assisted features."
    );
    if (serviceNode && aiNode) {
      link(serviceNode.id, aiNode.id);
    }
    updateNodeRisk(
      aiNode,
      "high",
      null,
      "AI/ML integration requires review for prompt injection and data leakage."
    );
  }

  if (validation && validation.summary) {
    recordInsight(validation.summary);
  }

  if (validation && Array.isArray(validation.requirements)) {
    validation.requirements.forEach((requirement) => {
      const descriptor = `${requirement.description || ""} ${requirement.type || ""}`.toLowerCase();
      const priority = String(requirement.priority || "").toLowerCase();
      const note = requirement.description || requirement.id || "Key requirement";
      const isHighPriority = priority.includes("high") || priority.includes("must") || priority.includes("p1");
      const mentionsSecurity = /(security|auth|encryption|compliance|audit|secret|token)/.test(descriptor);
      const mentionsData = /(data|pii|privacy|gdpr|storage|database|record)/.test(descriptor);
      const mentionsPayments = /(payment|billing|checkout|invoice)/.test(descriptor);

      if (mentionsSecurity || mentionsData || mentionsPayments || isHighPriority) {
        if (/(auth|identity|login|session)/.test(descriptor)) {
          const identityNode = ensureNode("identity", "Identity & Access", "service", "high");
          updateNodeRisk(
            identityNode,
            "high",
            note,
            `Requirement ${requirement.id || ""} emphasises identity controls.`
          );
          if (uiNode && identityNode) {
            link(uiNode.id, identityNode.id);
          }
          if (identityNode && serviceNode) {
            link(identityNode.id, serviceNode.id);
          }
        } else if (mentionsPayments) {
          const paymentNode = ensureNode("payments", "Payments Gateway", "external", "critical");
          updateNodeRisk(
            paymentNode,
            "critical",
            note,
            `Requirement ${requirement.id || ""} escalates payment handling risk.`
          );
          if (serviceNode && paymentNode) {
            link(serviceNode.id, paymentNode.id);
          }
        } else if (mentionsData) {
          updateNodeRisk(
            dataNode,
            "high",
            note,
            `Requirement ${requirement.id || ""} highlights sensitive data obligations.`
          );
        } else if (serviceNode) {
          updateNodeRisk(
            serviceNode,
            "high",
            note,
            `Requirement ${requirement.id || ""} requires hardened business logic.`
          );
        }
      }
    });
  }

  const nodes = Array.from(nodeMap.values()).map((node) => ({
    ...node,
    description: node.description || `No additional description recorded for ${node.label}.`,
  }));

  return {
    nodes,
    edges,
    insights: Array.from(insightSet),
  };
}

function renderUmlMap(resultText, validation, architecture) {
  const model = architecture || deriveUmlModel(resultText, validation);
  renderUmlDiagram(model);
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

function updatePreview(previewHtml, source, message) {
  if (previewHtml) {
    previewFrame.srcdoc = previewHtml;
    let stateLabel = "Model preview";
    let modifier = "success";
    if (source === "local_stub") {
      previewMessage.textContent = "Showing deterministic fallback stub preview.";
      stateLabel = "Stub preview";
      modifier = "warning";
    } else if (source === "local_programmer") {
      previewMessage.textContent = "Preview rendered from Vanguard's offline builder.";
      stateLabel = "Offline builder preview";
      modifier = "success";
    } else {
      previewMessage.textContent = "Preview extracted from model response.";
    }
    setPreviewState(stateLabel, modifier);
    return;
  }

  previewFrame.srcdoc = "";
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
  const validationMode = validationSelect ? validationSelect.value : "guided";

  if (!prompt) {
    output.textContent = "Please describe the application you would like to generate.";
    return;
  }

  setModeLabels(secure);
  output.textContent = "Generating application...";
  previewMessage.textContent = defaultPreviewMessage;
  setPreviewState("Rendering…", "muted");
  previewFrame.srcdoc = "";
  prepareValidationPanel(validationMode);
  prepareSandboxPanel();
  prepareUmlPanel();
  updateSandboxLink(null);
  if (dependencyEmpty) {
    dependencyEmpty.textContent = "Analysing dependencies…";
    dependencyEmpty.classList.remove("hidden");
  }
  if (dependencyContent) {
    dependencyContent.classList.add("hidden");
  }
  if (commitEmpty) {
    commitEmpty.textContent = "Building delivery plan…";
    commitEmpty.classList.remove("hidden");
  }
  if (commitList) {
    clearChildren(commitList);
  }
  renderPromptTokens([]);
  renderRuleSet([]);

  try {
    const response = await fetch("/api/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt, secure, validation_mode: validationMode }),
    });

    const contentType = response.headers.get("Content-Type") || "";
    let payload = null;
    let rawBody = null;

    if (contentType.includes("application/json")) {
      try {
        payload = await response.json();
      } catch (parseError) {
        if (!response.ok) {
          throw new Error("Unable to parse error response from server.");
        }
        throw parseError;
      }
    } else {
      rawBody = await response.text();
    }

    if (!response.ok) {
      const errorMessage =
        (payload && payload.error) ||
        (rawBody && rawBody.trim()) ||
        `Unable to generate application (HTTP ${response.status})`;
      throw new Error(errorMessage);
    }

    if (!payload || typeof payload !== "object") {
      throw new Error("Unexpected response from server while generating application.");
    }

    let message = typeof payload.result === "string" ? payload.result : "";
    if (!message) {
      message = "Generation succeeded but returned no textual output.";
    }
    if (payload.source === "local_model") {
      message += "\n\n(Response generated with the locally loaded Hugging Face model.)";
    } else if (payload.source === "local_programmer") {
      message += "\n\n(Response generated with Vanguard's embedded offline builder.)";
    } else if (payload.source === "local_stub") {
      message += "\n\n(Fell back to the deterministic local stub because no model was reachable.)";
    }

    output.textContent = message;
    updatePreview(payload.preview, payload.source);
    renderValidationAssets(payload.validation);
    renderSandboxAnalysis(payload.sandbox);
    renderUmlMap(payload.result, payload.validation, payload.architecture);
    updateSandboxLink(payload.sandbox_url);
    renderDependencies(payload.dependencies);
    renderCommitTimeline(payload.commits);
    renderPromptTokens(payload.prompt_tokens);
    renderPromptHistory(payload.history);
    renderRuleSet(payload.rule_set);
    if (payload.validation && payload.validation.mode && validationSelect) {
      validationSelect.value = payload.validation.mode;
    }
  } catch (error) {
    output.textContent = `Generation failed: ${error.message}`;
    updatePreview(null, null, "Rendering skipped because generation failed.");
    setValidationState("Validation failed", "warning");
    showUmlError("Architecture map unavailable because generation failed.");
    setSandboxState("Analysis unavailable", "warning");
  }
});

// Initialize mode label on load
setModeLabels(securityFilter.checked);
renderPromptTokens([]);
renderPromptHistory([]);
renderRuleSet([]);
renderDependencies(null);
renderCommitTimeline([]);
resetSandboxPanel();
