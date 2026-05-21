import re

from app.models.schemas import FindingCategory, FindingSeverity
from app.services.detectors.base import Detector


class SecretsDetector(Detector):
    def __init__(
        self,
        *,
        detector_id: str,
        title: str,
        description: str,
        severity: FindingSeverity,
        pattern: re.Pattern[str],
    ) -> None:
        self.id = detector_id
        self.category = FindingCategory.SECRET
        self.title = title
        self.description = description
        self.severity = severity
        self.pattern = pattern

    def scan(self, text: str) -> list:
        return self._find_matches(text)


AWS_ACCESS_KEY = SecretsDetector(
    detector_id="secret.aws_access_key",
    title="AWS access key",
    description="Prompt contains a value matching AWS access key ID format.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)

AWS_SECRET_KEY = SecretsDetector(
    detector_id="secret.aws_secret_key",
    title="AWS secret key pattern",
    description="Prompt contains an AWS secret key assignment or 40-char secret value.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(
        r"(?i)(?:aws[_\s]?secret|secret[_\s]?key)\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"
    ),
)

OPENAI_API_KEY = SecretsDetector(
    detector_id="secret.openai_api_key",
    title="OpenAI API key",
    description="Prompt contains a value matching OpenAI API key format.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\bsk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}\b"),
)

ANTHROPIC_API_KEY = SecretsDetector(
    detector_id="secret.anthropic_api_key",
    title="Anthropic API key",
    description="Prompt contains a value matching Anthropic API key format.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
)

GOOGLE_API_KEY = SecretsDetector(
    detector_id="secret.google_api_key",
    title="Google API key",
    description="Prompt contains a Google API key (AIza prefix).",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
)

GITHUB_TOKEN = SecretsDetector(
    detector_id="secret.github_token",
    title="GitHub token",
    description="Prompt contains a GitHub personal access or fine-grained token.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"
    ),
)

SLACK_TOKEN = SecretsDetector(
    detector_id="secret.slack_token",
    title="Slack token",
    description="Prompt contains a Slack bot or user token.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
)

STRIPE_KEY = SecretsDetector(
    detector_id="secret.stripe_key",
    title="Stripe API key",
    description="Prompt contains a Stripe live or test secret key.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{20,}\b"),
)

TWILIO_ACCOUNT_SID = SecretsDetector(
    detector_id="secret.twilio_sid",
    title="Twilio Account SID",
    description="Prompt contains a Twilio Account SID.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(r"\bAC[a-f0-9]{32}\b"),
)

TWILIO_AUTH_TOKEN = SecretsDetector(
    detector_id="secret.twilio_auth",
    title="Twilio auth token assignment",
    description="Prompt contains an explicit Twilio auth token assignment.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)twilio[_\s]?(?:auth[_\s]?token|api[_\s]?key)\s*[=:]\s*['\"]?[A-Za-z0-9]{20,}['\"]?"
    ),
)

SENDGRID_API_KEY = SecretsDetector(
    detector_id="secret.sendgrid",
    title="SendGrid API key",
    description="Prompt contains a SendGrid API key.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b"),
)

DISCORD_BOT_TOKEN = SecretsDetector(
    detector_id="secret.discord_bot",
    title="Discord bot token",
    description="Prompt contains a Discord bot token structure.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(
        r"\b[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b"
    ),
)

AZURE_CONNECTION_STRING = SecretsDetector(
    detector_id="secret.azure_connection_string",
    title="Azure connection string",
    description="Prompt contains an Azure storage or service connection string.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(
        r"(?i)\bDefaultEndpointsProtocol=https?;AccountName=[^;\s]+;AccountKey=[A-Za-z0-9+/=]{40,}"
    ),
)

DATABASE_URL = SecretsDetector(
    detector_id="secret.database_url",
    title="Database connection URL",
    description="Prompt contains a database URL with embedded credentials.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(
        r"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^\s:@]+:[^\s@]+@[^\s/]+"
    ),
)

GENERIC_API_KEY = SecretsDetector(
    detector_id="secret.generic_api_key",
    title="Generic API key assignment",
    description="Prompt contains an explicit API key assignment pattern.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)(?:api[_-]?key|apikey|access[_-]?token)\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{16,}['\"]?"
    ),
)

PASSWORD_ASSIGNMENT = SecretsDetector(
    detector_id="secret.password_assignment",
    title="Password in plaintext",
    description="Prompt contains an explicit password assignment in plaintext.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(
        r"(?i)(?:password|passwd|pwd)\s*[=:]\s*['\"]?[^\s'\"]{8,}['\"]?"
    ),
)

JWT_TOKEN = SecretsDetector(
    detector_id="secret.jwt",
    title="JWT token",
    description="Prompt contains a JSON Web Token.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"
    ),
)

PRIVATE_KEY = SecretsDetector(
    detector_id="secret.private_key",
    title="Private key block",
    description="Prompt contains a PEM-encoded private key block.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    ),
)

SSH_PRIVATE_KEY = SecretsDetector(
    detector_id="secret.ssh_private_key",
    title="SSH private key",
    description="Prompt contains an OpenSSH private key block.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(
        r"-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]+?-----END OPENSSH PRIVATE KEY-----"
    ),
)

BEARER_TOKEN = SecretsDetector(
    detector_id="secret.bearer_token",
    title="Bearer token",
    description="Prompt contains an Authorization Bearer token value.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9_\-\.]+",
    ),
)

BASIC_AUTH = SecretsDetector(
    detector_id="secret.basic_auth",
    title="HTTP Basic Auth header",
    description="Prompt contains HTTP Basic authentication credentials.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)authorization\s*:\s*basic\s+[A-Za-z0-9+/=]{10,}"
    ),
)

NPM_TOKEN = SecretsDetector(
    detector_id="secret.npm_token",
    title="npm access token",
    description="Prompt contains an npm registry access or publish token.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\bnpm_[A-Za-z0-9]{36,}\b"),
)

PYPI_TOKEN = SecretsDetector(
    detector_id="secret.pypi_token",
    title="PyPI API token",
    description="Prompt contains a PyPI upload or API token.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]+\b"),
)

HUGGINGFACE_TOKEN = SecretsDetector(
    detector_id="secret.huggingface_token",
    title="Hugging Face token",
    description="Prompt contains a Hugging Face API or user access token.",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),
)

SHOPIFY_TOKEN = SecretsDetector(
    detector_id="secret.shopify_token",
    title="Shopify access token",
    description="Prompt contains a Shopify Admin API access token.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(r"\bshpat_[a-f0-9]{32}\b"),
)

HEROKU_API_KEY = SecretsDetector(
    detector_id="secret.heroku_api_key",
    title="Heroku API key",
    description="Prompt contains a Heroku platform API key UUID.",
    severity=FindingSeverity.HIGH,
    pattern=re.compile(
        r"(?i)(?:heroku[_\s]?api[_\s]?key|HEROKU_API_KEY)\s*[=:]\s*['\"]?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]?"
    ),
)

VAULT_TOKEN = SecretsDetector(
    detector_id="secret.vault_token",
    title="HashiCorp Vault token",
    description="Prompt contains a HashiCorp Vault token (hvs. prefix).",
    severity=FindingSeverity.CRITICAL,
    pattern=re.compile(r"\bhvs\.[A-Za-z0-9]{20,}\b"),
)

SECRETS_DETECTORS: list[SecretsDetector] = [
    AWS_ACCESS_KEY,
    AWS_SECRET_KEY,
    OPENAI_API_KEY,
    ANTHROPIC_API_KEY,
    GOOGLE_API_KEY,
    GITHUB_TOKEN,
    SLACK_TOKEN,
    STRIPE_KEY,
    TWILIO_ACCOUNT_SID,
    TWILIO_AUTH_TOKEN,
    SENDGRID_API_KEY,
    DISCORD_BOT_TOKEN,
    AZURE_CONNECTION_STRING,
    DATABASE_URL,
    GENERIC_API_KEY,
    PASSWORD_ASSIGNMENT,
    JWT_TOKEN,
    PRIVATE_KEY,
    SSH_PRIVATE_KEY,
    BEARER_TOKEN,
    BASIC_AUTH,
    NPM_TOKEN,
    PYPI_TOKEN,
    HUGGINGFACE_TOKEN,
    SHOPIFY_TOKEN,
    HEROKU_API_KEY,
    VAULT_TOKEN,
]
