# Getting Started with Protegrity Protection APIs

[![Binder](https://mybinder.org/badge_logo.svg)](https://mybinder.org/v2/gh/Protegrity-AI-Developer-Edition/protegrity-ai-developer-edition/main?filepath=data-protection/samples/python/sample-app-protect-unprotect/getting-started-protection.ipynb)

## 2-Minute to First API Call

This interactive Jupyter notebook provides the fastest way to make your first Protegrity Protection API call. No local setup required—just click the Binder badge above or click [here](https://mybinder.org/v2/gh/Protegrity-AI-Developer-Edition/protegrity-ai-developer-edition/main?filepath=data-protection/samples/python/sample-app-protect-unprotect/getting-started-protection.ipynb) to launch a browser-based environment.

## What You'll Learn

- How to authenticate with the Protegrity Developer Edition API
- How to protect sensitive data (names, credit cards, etc.)
- How to unprotect data
- How to perform bulk protection operations

## Requirements

**For Both Options:**
- A Google or GitHub account to sign in (or [Developer Edition API credentials](https://www.protegrity.com/developers/dev-edition-api))

- Internet connection (for API calls)

**For Local Installation Only (Option 2):**
- Python >= 3.11

## Quick Start Options

### Option 1: Run in Browser (Recommended for First-Time Users)

Click the Binder badge above to launch an interactive environment. In the notebook, sign in with Google or GitHub, or enter your email, password, and API key.

### Option 2: Run Locally

1. Clone this repository
2. Install dependencies:
   ```bash
   pip install -r shared/requirements.txt
   ```
3. Launch Jupyter:
   ```bash
   jupyter notebook data-protection/samples/python/sample-app-protect-unprotect/getting-started-protection.ipynb
   ```
4. Follow the notebook instructions

## What's Inside

The notebook includes hands-on examples for:

1. **Basic Protection** - Protect and unprotect a name
2. **Multiple Data Elements** - Work with credit cards, SSNs, emails
3. **Bulk Operations** - Protect multiple values at once
4. **Error Handling** - Understand API responses and error codes

## Security Notes

- Credentials are only stored in your browser session
- Never commit credentials to version control
- All API calls use HTTPS encryption
- No data persistence—tokens are cleared after session ends

## Next Steps

After completing this notebook, explore:

- **Data Discovery Samples** - Automatically find and classify sensitive data
- **Semantic Guardrails** - Add AI safety controls
- **Synthetic Data Generation** - Create realistic test data

## Support

- **Documentation:** [https://developer.docs.protegrity.com/](https://developer.docs.protegrity.com/)
- **Developer Portal:** [https://www.protegrity.com/developers](https://www.protegrity.com/developers)
- **GitHub Discussions:** [https://github.com/orgs/Protegrity-AI-Developer-Edition/discussions](https://github.com/orgs/Protegrity-AI-Developer-Edition/discussions)
- **API Reference:** [Python SDK Documentation](https://docs.protegrity.com/protectors/10.0/docs/ap/ap_python/)

## License

See [LICENSE](../../../LICENSE) file in the root directory.
