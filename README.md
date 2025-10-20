# Prompted Application Builder

This demo app showcases how a Hugging Face text-generation model can turn a
brief into either a hardened or intentionally vulnerable application example.
The UI provides a single prompt bar plus a security filter toggle so you can
compare outputs from the same base requirements.

## Features

- Deterministic generation powered by Hugging Face inference (`microsoft/CodeGPT-small-py` by default).
- Security filter toggle that asks the model for either a secure or deliberately vulnerable implementation.
- Modern single-page UI with clear mode indicators and formatted output panel.

## Getting Started

1. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

2. Configure your Hugging Face access. The demo uses the Inference API and
   expects a personal token via the standard environment variable:

   ```bash
   export HUGGINGFACEHUB_API_TOKEN=your_token_here
   ```

   Optionally select an alternate model tuned for app creation:

   ```bash
   export APP_MODEL_ID=your-preferred-model
   ```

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
- When a remote generation fails, the API responds with a `source` field set to
  `local_stub` and returns a curated Flask example that mirrors the requested
  security posture.
