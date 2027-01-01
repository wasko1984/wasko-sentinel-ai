# WASKO Sentinel AI

A Gemini-powered defensive cybersecurity triage prototype built with Streamlit.

## Features in this first version
- Analyse pasted phishing emails, SMS, URLs as text, security alerts, and incident descriptions.
- Analyse an optional screenshot using Gemini multimodal input.
- English and Hausa response options.
- Download the result as a Markdown report.
- Does not intentionally persist submitted evidence in a database.

## 1. Create a Gemini API key
Create a key at https://aistudio.google.com/apikey.

Do not commit the key to GitHub or paste it into source code.

## 2. Run in Google Colab
1. Open https://colab.research.google.com/ and create a notebook.
2. In the left sidebar, open **Secrets** (key icon).
3. Add a secret named `GEMINI_API_KEY`, paste your key as its value, and enable notebook access.
4. Run:

```python
!pip -q install -r requirements.txt
```

Upload `app.py` and `requirements.txt` into the Colab session, then run:

```python
!streamlit run app.py --server.port 8501 --server.headless true
```

Colab does not automatically expose a Streamlit server as a public website. Use a trusted tunnel only for temporary testing, or deploy through Streamlit Community Cloud.

## 3. Deploy on Streamlit Community Cloud
1. Create a GitHub repository and upload `app.py`, `requirements.txt`, and this README.
2. Open https://share.streamlit.io/ and sign in with GitHub.
3. Create an app, select your repository, branch, and `app.py`.
4. Open **Advanced settings → Secrets** and add:

```toml
GEMINI_API_KEY = "YOUR_REAL_KEY"
```

5. Deploy. Never upload `.streamlit/secrets.toml` containing a real key to GitHub.

## Model
The default model is `gemini-3.8-flash`. If that model is unavailable to your API project, set the `GEMINI_MODEL` environment variable to a model currently listed as available in Google AI Studio.

## Important limitations
- This is AI-assisted triage, not a real antivirus, EDR, URL reputation service, malware sandbox, or forensic acquisition tool.
- URLs are not opened or externally scanned.
- Model output can be incorrect. Validate findings before taking consequential action.
- Do not upload confidential records, credentials, OTPs, or sensitive personal data.
