# Prompted Application Builder

This demo app showcases how a locally hosted Hugging Face text-generation model
can turn a brief into either a hardened or intentionally vulnerable application
example. The UI provides a single prompt bar plus a security filter toggle so
you can compare outputs from the same base requirements without relying on the
Inference API.

## Features

- Deterministic generation powered by an on-disk Hugging Face model (`microsoft/CodeGPT-small-py` by default).
- Security filter toggle that asks the model for either a secure or deliberately vulnerable implementation.
- Modern single-page UI with clear mode indicators, formatted output panel, and a live preview backed by a hardened sandbox (`/preview/<id>`) that isolates generated apps, instruments their runtime behaviour, and surfaces telemetry alongside the builder.
- Validation selector that expands each prompt into user stories, requirements, automated test cases, a traceability matrix, and a downloadable QA PDF for assurance reviews.
- Deterministic local-only operation that never makes network calls once the model is cached.
- Dedicated vibe protection dashboard with guardrail metrics for quick health checks.

## Getting Started

1. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

2. Download a compact causal language model that fits in local storage and the
   Hugging Face cache (for example, `microsoft/CodeGPT-small-py`). You can use
   `huggingface-cli download` or run a short Python script once to cache the
   weights while you have network access.

3. Configure the server to point at the cached model. By default it looks for
   `microsoft/CodeGPT-small-py`, so you only need to set variables if you use a
   different identifier or want to adjust token limits:

   ```bash
   export APP_LOCAL_MODEL_ID=microsoft/CodeGPT-small-py  # change if needed
   export APP_LOCAL_MODEL_LOCAL_ONLY=1                   # prevent remote downloads
   export APP_LOCAL_MODEL_MAX_INPUT_TOKENS=768          # optional tweaks
   export APP_LOCAL_MODEL_MAX_NEW_TOKENS=512            # optional tweaks
   ```

   Make sure `transformers` and `torch` are installed and the model weights are
   present in the local Hugging Face cache directory before starting the app.

4. Start the application. You can either invoke the Flask CLI or run the module
   directly—both commands serve the UI on port 5000:

   ```bash
   # Option A: use the Flask CLI (works anywhere Flask is installed)
   flask --app app run

   # Option B: run the module directly (handy for Docker or Procfile setups)
   python app.py
   ```

5. Open <http://127.0.0.1:5000> in your browser to reach the app builder. Supply
   an application brief, toggle the security filter to compare secure and
   vulnerable outputs, and inspect the `source` banner below the results. When
   the response includes HTML, the live preview iframe points at a dedicated
   `/preview/<id>` route that wraps the markup in a hardened sandbox. Click
   **Open sandbox** to launch the generated app in another tab and review the
   runtime logs captured by the instrumentation. If the model is unavailable the
   app falls back to a deterministic local stub so you still receive example
   code for each mode. Use the navigation link in the header—or browse to
   <http://127.0.0.1:5000/dashboard>—to review live vibe protection metrics.

### Preview cache

Generated preview documents are cached in-memory so the iframe (and the **Open
sandbox** link) can retrieve them on demand. By default, the server keeps
the 16 most recent previews. Adjust this behaviour by setting
`APP_PREVIEW_CACHE_LIMIT` before launching the app.

### Validation packs and QA reporting

Select a validation mode beneath the prompt field to expand each request into
structured quality artefacts. The **Validation assets** panel summarises the
generated user stories, requirements, automated test cases, and the
traceability matrix that links them together. When a validation mode is
enabled the API response includes a `validation` object covering:

- `mode`, `summary`, and `generated_at` metadata for the current prompt.
- `user_stories`, `requirements`, and `test_cases` arrays you can export or
  feed into external tooling.
- `traceability`, which records the relationship between user stories,
  requirements, and test coverage.
- `pdf_url`, a temporary link to a downloadable QA report for audit purposes.

Validation PDFs are cached in-memory alongside preview documents. Tweak the
capacity via `APP_PDF_CACHE_LIMIT` (defaults to 8) if you need to retain more
reports during a session. The download button links to `/validation/pdf/<id>`,
which streams the corresponding report with a `Content-Disposition`
attachment header for easy archiving.

### Sandbox evaluation environment

Whenever the generator returns HTML, the server wraps the markup in an
instrumented document that runs inside a locked-down
`<iframe sandbox="allow-scripts allow-forms">`. The sandbox page:

- Injects an agent that mirrors `console.log`, `console.warn`, and
  `console.error` messages back to the parent frame.
- Captures runtime exceptions and unhandled promise rejections so issues appear
  alongside the preview instead of disappearing silently.
- Injects an inline Content Security Policy and referrer policy directly into
  the generated document, ensuring strict origin isolation even though the
  preview is delivered via `srcdoc`.
- Blocks outbound networking APIs (`fetch`, `XMLHttpRequest`, `WebSocket`,
  `EventSource`, and `navigator.sendBeacon`) while logging the attempted
  destinations, so potentially unsafe previews cannot exfiltrate data or reach
  the wider internet.
- Disables cookie writes, clipboard access, and pop-ups, and applies a
  zero-trust `Permissions-Policy` to the iframe so sensitive browser
  capabilities remain unavailable to generated code.
- Offers a reload control so you can re-run the generated experience without
  refreshing the entire builder UI.

The live preview inside the main UI embeds the sandbox document, meaning every
generated experience is evaluated with these protections whether you view it in
place or open it in a separate tab.

#### Sandbox architecture diagram

```mermaid
flowchart TD
  PromptForm[User prompt & filter] -->|POST /api/generate| Generator[Flask generator]
  Generator -->|Stores HTML| Cache[Preview cache]
  Cache -->|preview_id| Renderer[/preview/&lt;id&gt;]
  Renderer -->|Sandboxed iframe| BuilderUI[Builder UI]
  Renderer -->|Console &amp; security events| Telemetry[Sandbox telemetry stream]
  Telemetry --> BuilderUI
```

### Running with Docker

1. Build the image (if you have not already):

   ```bash
   docker build -t prompted-app-builder .
   ```

2. Run the container while exposing port 5000 and pointing at the cached
   weights. Mount your local Hugging Face cache so the model files are
   available inside the container:

   ```bash
   docker run \
     -e APP_LOCAL_MODEL_ID=microsoft/CodeGPT-small-py \
     -e APP_LOCAL_MODEL_LOCAL_ONLY=1 \
     -v ~/.cache/huggingface:/root/.cache/huggingface:ro \
     -p 5000:5000 \
     prompted-app-builder
   ```

   The container now launches `python app.py`, binding Flask directly to
   `0.0.0.0:5000`. After it starts, open <http://127.0.0.1:5000> in your browser
   to use the builder and <http://127.0.0.1:5000/dashboard> for the guardrail
   dashboard. Docker Desktop users should prefer `localhost`/`127.0.0.1`; the
   container's internal IPs (for example `172.17.0.x`) are not reachable from
   the host on macOS or Windows. Adjust the bind mount path if your Hugging Face
   cache is stored elsewhere.

### Semgrep Policy Enforcement

The CI pipeline enforces a Semgrep policy focused on security guardrails for the
generated Flask applications and any bundled front-end artefacts. The ruleset
blocks:

- Enabling Flask debug mode outside intentionally vulnerable fixtures.
- Interpolating request data into SQL strings instead of using parameterised
  queries.
- Passing user input to OS command execution helpers (`os.system`,
  `subprocess.*`, `eval`, `exec`) or spawning shells with `shell=True`.
- Using weak cryptography primitives such as MD5/SHA-1 digests.
- Deserialising untrusted data with unsafe helpers (`pickle`, `dill`,
  `marshal`, or `yaml.load` without a safe loader).
- Writing dynamic markup into `innerHTML`/`outerHTML`, `insertAdjacentHTML`, or
  `document.write` in JavaScript instead of using safer DOM APIs.

The Dockerfile installs Semgrep temporarily during builds and fails fast if any
rule is violated.

Run the policy locally before committing changes:

```bash
pip install semgrep
semgrep --error --config semgrep/ci.yml
```

If you add new intentional security anti-patterns for demonstration purposes,
annotate those lines with `# nosemgrep` (for Python) or `// nosemgrep` (for
JavaScript) so the stricter policy keeps blocking genuine regressions without
flagging the known vulnerable examples.

## Project Structure

```
.
├── app.py              # Flask server with local Hugging Face model loading
├── templates/
│   ├── index.html      # Single-page UI with generator form & preview
│   └── dashboard.html  # Metrics dashboard for vibe protection system
├── static/
│   ├── app.js          # Client-side logic for prompt submission & preview
│   ├── dashboard.js    # Dashboard data hydration
│   └── styles.css      # Styling for builder, preview, and dashboard panels
└── requirements.txt    # Python dependency list
```

## Notes

- Generation requests are deterministic (`do_sample=False`, fixed seed) to aid
  reproducibility when comparing secure and vulnerable variants.
- The default model is geared toward Python application snippets. Swap
  `APP_LOCAL_MODEL_ID` for another Hugging Face text-generation model if you
  need a different stack or language.
- The API response includes a `source` field: `local_model` when the locally
  loaded weights produced the answer and `local_stub` when the deterministic
  fallback was required.
- A `preview` field accompanies generation responses and is rendered in the UI
  whenever the model (or deterministic stub) yields valid HTML.
- When a validation mode is active the response also contains a `validation`
  block with derived user stories, requirements, test cases, traceability
  links, and a `pdf_url` pointing at the generated QA report.
