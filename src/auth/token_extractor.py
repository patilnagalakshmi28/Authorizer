from src.exceptions.auth_exceptions import MissingTokenException
import jwt
from src.exceptions.auth_exceptions import InvalidTokenException, UnknownIssuerException, IssuerNotFoundException
from src.config.logger_config import get_logger
from src.config.environment_variables import PING_ISSUER_URL, PING_JWKS_URL, PING_CLIENT_ID, COGNITO_ISSUER_URL, COGNITO_CLIENT_ID

logger = get_logger()

def extract_token(event):
    """
    Extract JWT token from the authorization header

    Args:
        event: API Gateway event

    Returns:
        str: The extracted JWT token

    Raises:
        MissingTokenException: If authorization token is missing
    """
    auth_header = event.get('authorizationToken')
    if not auth_header:
        logger.warning("Missing Authorization token")
        raise MissingTokenException("Missing Authorization token")

    # Remove 'Bearer ' prefix if present
    return auth_header[7:] if auth_header.startswith('Bearer ') else auth_header


def get_issuer_info(token):
    """
    Detect the token issuer and return relevant configuration

    Args:
        token: JWT token

    Returns:
        dict: Information about the issuer including provider, issuer URL, JWKS URL, and audience

    Raises:
        IssuerNotFoundException: If issuer claim is not found in token
        UnknownIssuerException: If issuer is not recognized
        InvalidTokenException: If token cannot be decoded
    """
    try:
        # Decode without verifying signature or expiry to inspect claims
        unverified_claims = jwt.decode(token, options={"verify_signature": False, "verify_exp": False})
        issuer = unverified_claims.get("iss")

        if not issuer:
            logger.warning("Issuer not found in token")
            raise IssuerNotFoundException("Issuer not found in token")

        # Check for Ping Identity issuer
        if issuer.startswith(PING_ISSUER_URL):
            logger.info(f"Detected Ping Identity issuer: {issuer}")
            return {
                "provider": "ping",
                "issuer": issuer,
                "jwks_url": PING_JWKS_URL,
                "audience": PING_CLIENT_ID
            }
        # Check for AWS Cognito issuer
        elif issuer.startswith(COGNITO_ISSUER_URL):
            logger.info(f"Detected Cognito issuer: {issuer}")
            return {
                "provider": "cognito",
                "issuer": issuer,
                "jwks_url": f"{issuer}/.well-known/jwks.json",
                "audience": COGNITO_CLIENT_ID
            }
        else:
            logger.warning(f"Unknown issuer: {issuer}")
            raise UnknownIssuerException(f"Unknown issuer: {issuer}")

    except jwt.DecodeError as e:
        logger.error(f"Unable to decode JWT to inspect claims: {str(e)}")
        raise InvalidTokenException("Invalid token format")