import os


# LiteLLM loads a .env file from the working directory at import unless this is set.
os.environ.setdefault("LITELLM_MODE", "PRODUCTION")
# It also downloads the Anthropic beta-header list at the first Claude call; the
# copy in the package matches the installed version.
os.environ.setdefault("LITELLM_LOCAL_ANTHROPIC_BETA_HEADERS", "True")
