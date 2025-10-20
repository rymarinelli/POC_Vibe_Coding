# Prompted Application Builder

This demo app showcases how a Hugging Face text-generation model can turn a
brief into either a hardened or intentionally vulnerable application example.
The UI provides a single prompt bar plus a security filter toggle so you can
compare outputs from the same base requirements.

## Features

- Deterministic generation powered by Hugging Face inference (`microsoft/CodeGPT-small-py` by default).
- Security filter toggle that asks the model for either a secure or deliberately vulnerable implementation.
- Modern single-page UI with clear mode indicators and formatted output panel.
- Optional fully local generation path for small models that fit on disk.

## Getting Started

1. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

2. Configure how the generator should run.

   **Remote inference (default).** Supply a Hugging Face Inference API token
   and, optionally, override the model identifier:

   ```bash
   export HUGGINGFACEHUB_API_TOKEN=your_token_here
   ```

   export APP_MODEL_ID=your-preferred-model
   ```

   **Local inference (no network calls).** Download a small causal language
   model that fits on your machine (for example,
   `microsoft/CodeGPT-small-py`) and expose its identifier through
   `APP_LOCAL_MODEL_ID`. The server loads it with `transformers` and will use it
   before attempting any remote calls:

   ```bash
   export APP_LOCAL_MODEL_ID=microsoft/CodeGPT-small-py
   # Optional: set APP_LOCAL_MODEL_LOCAL_ONLY=1 to avoid remote downloads
   # Optional: tune max token counts for constrained hardware
   export APP_LOCAL_MODEL_MAX_INPUT_TOKENS=768
   export APP_LOCAL_MODEL_MAX_NEW_TOKENS=512
   ```

   When running locally you need the model weights on disk (either cached from
   an earlier download or manually placed in the Hugging Face cache directory)
   plus the `transformers` and `torch` packages installed.

3. Run the development server:

   ```bash
   flask --app app run --debug
   ```

4. Open <http://127.0.0.1:5000> and supply an application brief. Toggle the
   security filter to compare secure and vulnerable outputs. If the app cannot
   reach Hugging Face, it now falls back to a deterministic local stub so you
   still receive example code for each mode.

### Running with Docker

1. Build the image (if you have not already):

   ```bash
   docker build -t prompted-app-builder .
   ```

2. Run the container while supplying your Hugging Face token and exposing port
   5000:

   ```bash
   docker run \
     -e HUGGINGFACEHUB_API_TOKEN=your_token_here \
     -e APP_MODEL_ID=your-preferred-model \
     -e APP_LOCAL_MODEL_ID=microsoft/CodeGPT-small-py \
     -p 5000:5000 \
     prompted-app-builder
   ```

   After the container starts, open <http://127.0.0.1:5000> in your browser to
   use the app. If you do not need to override the model, you can omit the
   `APP_MODEL_ID` line.

## Project Structure

```
.
├── app.py              # Flask server with Hugging Face integration
├── templates/
│   └── index.html      # Single-page UI with generator form
├── static/
│   ├── app.js          # Client-side logic for prompt submission
│   └── styles.css      # Styling for form, toggle, and output panel
└── requirements.txt    # Python dependency list
```

## Notes

- Generation requests are deterministic (`do_sample=False`, fixed seed) to aid
  reproducibility when comparing secure and vulnerable variants.
- The default model is geared toward Python application snippets. Swap
  `APP_MODEL_ID` for another Hugging Face text-generation model if you need a
  different stack or language.
- The API response includes a `source` field: `local_model` when the locally
  loaded weights produced the answer, `huggingface` when the remote Inference
  API responded, and `local_stub` when the deterministic fallback was required.
