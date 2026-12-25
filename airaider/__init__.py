import os


# LiteLLM loads a .env file from the working directory at import unless this is set.
os.environ.setdefault("LITELLM_MODE", "PRODUCTION")
