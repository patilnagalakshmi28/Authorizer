import os
import json

PING_ISSUER_URL = os.getenv('PING_ISSUER_URL')
PING_JWKS_URL = os.getenv('PING_JWKS_URL')
PING_CLIENT_ID = os.getenv('PING_CLIENT_ID')

COGNITO_ISSUER_URL = os.getenv('COGNITO_ISSUER_URL')
COGNITO_CLIENT_ID = os.getenv('COGNITO_CLIENT_ID')

def get_scope_methods_mapping():
    try:
        return json.loads(os.getenv('SCOPE_METHODS_MAPPING', '{}'))
    except json.JSONDecodeError as e:
        from src.exceptions.auth_exceptions import ConfigurationException
        raise ConfigurationException(f"Invalid SCOPE_METHODS_MAPPING format: {str(e)}")


def validate_config():
    """
    Validate that all required environment variables are set
    """
    required_vars = [
        ('PING_ISSUER_URL', PING_ISSUER_URL),
        ('PING_JWKS_URL', PING_JWKS_URL),
        ('PING_CLIENT_ID', PING_CLIENT_ID)
    ]

    missing = [name for name, value in required_vars if not value]

    if missing:
        from src.exceptions.auth_exceptions import ConfigurationException
        raise ConfigurationException(f"Missing required environment variables: {', '.join(missing)}")
